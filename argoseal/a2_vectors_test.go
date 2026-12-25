package argoseal

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"

	"filippo.io/mlkem768/xwing"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func a2KATHeader(t *testing.T, suite uint16, seeds [][32]byte) (A2Header, []byte, [32]byte, [32]byte, [][32]byte, []byte) {
	t.Helper()
	n := len(seeds)
	h := A2Header{Version: A2Version, Suite: suite, Flags: 0, PayloadKind: KindOpaque, TransformID: map[uint16]uint8{A2SuiteStable: A2TransformNone, A2SuiteTensor: A2TransformT64V2}[suite], ChunkSize: A2ChunkSize, SlotCount: uint16(n), HeaderLen: uint32(a2HeaderLenForSlots(n))}
	for i := range h.NoncePrefix {
		h.NoncePrefix[i] = byte(0x10 + i)
	}
	prefix, err := marshalA2Prefix(h)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, int(h.HeaderLen))
	copy(raw[:A2HeaderPrefixSize], prefix[:])
	var hints []byte
	for i, seed := range seeds {
		dk, err := xwing.NewKeyFromSeed(seed[:])
		if err != nil {
			t.Fatal(err)
		}
		pk := dk.EncapsulationKey()
		hint := a2RecipientHint(pk)
		hints = append(hints, hint[:]...)
		slot := raw[A2HeaderPrefixSize+A2SlotSize*i:]
		copy(slot[:16], hint[:])
		for j := 0; j < 24; j++ {
			slot[16+j] = byte(0x40 + i*0x18 + j)
		}
		for j := 0; j < xwing.CiphertextSize; j++ {
			slot[40+j] = byte((j*7 + 3 + i*11) % 251)
		}
	}
	hb := a2HBind(raw, n)
	var ak [32]byte
	for i := range ak {
		ak[i] = byte(i)
	}
	var ksats [][32]byte
	for i := range seeds {
		slot := raw[A2HeaderPrefixSize+A2SlotSize*i:]
		nonce := slot[16:40]
		ss := make([]byte, 32)
		for j := range ss {
			ss[j] = byte(0x80 + i*0x20 + j)
		}
		keyInfo, aad := a2SlotInfo(nil, hb, i)
		ks := a2HKDF32(ss, nonce, keyInfo)
		ksats = append(ksats, ks)
		aead, err := chacha20poly1305.NewX(ks[:])
		if err != nil {
			t.Fatal(err)
		}
		wrapped := aead.Seal(nil, nonce, ak[:], aad)
		copy(slot[1160:1208], wrapped)
	}
	prefixLen := A2HeaderPrefixSize + A2SlotSize*n
	tagAEAD, _ := chacha20poly1305.NewX(ak[:])
	tag := tagAEAD.Seal(nil, nonceHeader(h.NoncePrefix), nil, a2HeaderTagAAD(raw, prefixLen))
	copy(raw[prefixLen:prefixLen+16], tag)
	hfull := sha256.Sum256(raw)
	info := append(append([]byte(nil), a2LabelAEADKey...), hfull[:]...)
	kaead := a2HKDF32(ak[:], h.NoncePrefix[:], info)
	return h, raw, hb, hfull, ksats, kaead[:]
}

func TestA2KATVectors(t *testing.T) {
	var seeds [][32]byte
	for s := 0; s < 2; s++ {
		var seed [32]byte
		for i := range seed {
			seed[i] = byte(s*32 + i)
		}
		seeds = append(seeds, seed)
	}
	type recipientOut struct {
		SeedHex string `json:"seed_hex"`
		SeedB64 string `json:"seed_base64"`
		Public  string `json:"public_key_base64"`
		Hint    string `json:"hint_hex"`
	}
	var recips []recipientOut
	for _, seed := range seeds {
		dk, _ := xwing.NewKeyFromSeed(seed[:])
		pk := dk.EncapsulationKey()
		hint := a2RecipientHint(pk)
		recips = append(recips, recipientOut{hex.EncodeToString(seed[:]), base64.StdEncoding.EncodeToString(seed[:]), base64.StdEncoding.EncodeToString(pk), hex.EncodeToString(hint[:])})
	}
	type vectorOut struct {
		Name           string              `json:"name"`
		Format         string              `json:"format"`
		SuiteID        uint16              `json:"suite_id"`
		TransformID    uint8               `json:"transform_id"`
		Experimental   bool                `json:"experimental"`
		HeaderTemplate string              `json:"header_template_hex"`
		HBind          string              `json:"hbind_hex"`
		HFull          string              `json:"h_full_hex"`
		HeaderTag      string              `json:"header_tag_hex"`
		KEys           map[string]string   `json:"key_derivation"`
		SlotKDFs       []map[string]string `json:"slot_kdfs"`
	}
	var vectors []vectorOut
	ak := make([]byte, 32)
	for i := range ak {
		ak[i] = byte(i)
	}
	for _, suite := range []uint16{A2SuiteStable, A2SuiteTensor} {
		h, raw, hb, hfull, ks, _ := a2KATHeader(t, suite, seeds)
		prefixLen := A2HeaderPrefixSize + A2SlotSize*int(h.SlotCount)
		kaeadInfo := append(append([]byte(nil), a2LabelAEADKey...), hfull[:]...)
		kaead := a2HKDF32(ak, h.NoncePrefix[:], kaeadInfo)
		keys := map[string]string{"k_aead_hex": hex.EncodeToString(kaead[:])}
		if suite == A2SuiteTensor {
			pt := []byte{0, 5, 0, 2, 0, 1, 0, 1}
			kin := make([]byte, 64)
			rd := hkdf.New(sha512.New, ak, hfull[:], append(append([]byte(nil), a2LabelT64In...), pt...))
			_, _ = io.ReadFull(rd, kin)
			kout := make([]byte, 64)
			rd = hkdf.New(sha512.New, ak, hfull[:], append(append([]byte(nil), a2LabelT64Out...), pt...))
			_, _ = io.ReadFull(rd, kout)
			keys["k_in_hex"] = hex.EncodeToString(kin)
			keys["k_out_hex"] = hex.EncodeToString(kout)
		}
		var slots []map[string]string
		for i := 0; i < int(h.SlotCount); i++ {
			slot := raw[A2HeaderPrefixSize+A2SlotSize*i:]
			ss := make([]byte, 32)
			for j := range ss {
				ss[j] = byte(0x80 + i*0x20 + j)
			}
			keyInfo, aad := a2SlotInfo(nil, hb, i)
			slots = append(slots, map[string]string{
				"index": fmt.Sprint(i), "shared_secret_hex": hex.EncodeToString(ss),
				"slot_nonce_hex": hex.EncodeToString(slot[16:40]),
				"info_hex":       hex.EncodeToString(keyInfo), "aad_hex": hex.EncodeToString(aad),
				"k_slot_hex": hex.EncodeToString(ks[i][:]), "wrapped_ak_hex": hex.EncodeToString(slot[1160:1208]),
			})
		}
		formatName := "ArgoSeal-A2"
		if suite == A2SuiteTensor {
			formatName = "ArgoSeal-A2-X"
		}
		vectors = append(vectors, vectorOut{Name: fmt.Sprintf("A2-%d", suite), Format: formatName, SuiteID: suite, TransformID: h.TransformID, Experimental: suite == A2SuiteTensor,
			HeaderTemplate: hex.EncodeToString(raw), HBind: hex.EncodeToString(hb[:]), HFull: hex.EncodeToString(hfull[:]), HeaderTag: hex.EncodeToString(raw[prefixLen : prefixLen+16]), KEys: keys, SlotKDFs: slots})
	}
	doc := map[string]interface{}{
		"schema":      "argoseal-a2-kat-1",
		"description": "Deterministic A2 Header/HBIND/H_full, synthetic-KEM slot framing and KDF vectors. KEM ciphertexts in these templates are fixed synthetic bytes, not valid X-Wing ciphertexts; they are for byte-layout and KDF KATs only. A2-X K_in/K_out are included; T64-2 primitive KATs are in docs/vectors-a2-t64.json.",
		"ak_hex":      hex.EncodeToString(ak), "nonce_prefix_hex": "101112131415161718191a1b1c1d1e1f",
		"slot_count": 2, "recipient_seeds": recips, "vectors": vectors,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want := append(out, '\n')
	onDisk, err := os.ReadFile("docs/vectors-a2.json")
	if err != nil {
		t.Fatalf("read docs/vectors-a2.json: %v", err)
	}
	if !bytes.Equal(onDisk, want) {
		t.Fatal("docs/vectors-a2.json differs from generated A2 Header/KDF vectors")
	}
}
