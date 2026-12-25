package argoseal

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"filippo.io/mlkem768/xwing"
)

func TestA2VaultRecipientRoundTripAndStrictNEG(t *testing.T) {
	pass := []byte("ArgoSeal A2 vault roundtrip passphrase")
	vb, rec, err := CreateVault(pass, Params{MemoryKiB: 64, Time: 1, Threads: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(vb) < vaultMinFileSize || !bytes.HasPrefix(vb, []byte("ARGVAULT")) {
		t.Fatalf("bad vault file size/magic: %d", len(vb))
	}
	v, err := ParseVault(vb, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Recipient(); got == nil || !bytes.Equal(got.PublicKey, rec.PublicKey) || got.Hint != rec.Hint {
		t.Fatal("unlocked vault recipient differs from CreateVault recipient")
	}
	defer v.Close()
	if _, err := ParseVault(vb, []byte("this is the wrong A2 vault passphrase"), nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("wrong vault pass: %v, want ErrAuthentication", err)
	}
	// Byte flips in the header metadata, salt/nonce, ciphertext and tag.
	for _, off := range []int{0, 8, 10, 12, 14, 16, 20, 24, 25, 28, 44, 68, len(vb) - 1} {
		bad := append([]byte(nil), vb...)
		bad[off] ^= 0x01
		if _, err := ParseVault(bad, pass, nil); err == nil {
			t.Errorf("ParseVault accepted byte %d mutation", off)
		}
	}
	for _, n := range []int{0, 47, 67, 68, 83} {
		if _, err := ParseVault(vb[:n], pass, nil); err == nil {
			t.Errorf("ParseVault accepted truncated vault length %d", n)
		}
	}
	// Limits are checked before Argon2id allocation.
	if _, err := ParseVault(vb, pass, &Limits{MaxMemoryKiB: 32}); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("vault memory limit: %v, want ErrResourceLimit", err)
	}
	// New encryption requires 12 code points; an empty/nil passphrase is rejected.
	for _, p := range [][]byte{nil, []byte("too short")} {
		if _, _, err := CreateVault(p, Params{MemoryKiB: 64, Time: 1, Threads: 1}, nil); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("CreateVault pass %q: %v", p, err)
		}
	}
	// Vault is not an archive for any A2/T1/A1 reader.
	var out bytes.Buffer
	if _, err := A2Open(&out, bytes.NewReader(vb), v, nil); err == nil {
		t.Error("A2Open accepted a Vault as an archive")
	}
	if _, err := T1Inspect(bytes.NewReader(vb), nil); err == nil {
		t.Error("T1Inspect accepted a Vault")
	}
	// Closed vault is not usable.
	v.Close()
	if v.Recipient() != nil {
		t.Error("closed vault returned a recipient")
	}
	if _, err := A2Open(&out, bytes.NewReader(nil), v, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("A2Open with closed vault: %v", err)
	}

	// Recipient JSON: round trip, canonical fields, unknown/trailing/base64/hint.
	bundle, err := rec.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRecipientPublic(bundle)
	if err != nil || !bytes.Equal(parsed.PublicKey, rec.PublicKey) || parsed.Hint != rec.Hint {
		t.Fatalf("recipient JSON round trip failed: err=%v", err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"unknown field", append(append([]byte(nil), bundle[:len(bundle)-1]...), []byte(`,"extra":1}`)...)},
		{"trailing JSON", append(append([]byte(nil), bundle...), []byte(` {}`)...)},
		{"wrong schema", bytes.Replace(bundle, []byte(recipientSchema), []byte("argoseal-recipient-v0"), 1)},
		{"invalid base64", bytes.Replace(bundle, []byte(`"public_key":"`), []byte(`"public_key":"!!!!`), 1)},
		{"wrong hint", bytes.Replace(bundle, []byte(`"hint":"`), []byte(`"hint":"ff`), 1)},
	} {
		if _, err := ParseRecipientPublic(tc.data); err == nil {
			t.Errorf("ParseRecipientPublic accepted %s", tc.name)
		}
	}
	// Oversized public key (valid base64, wrong decoded length).
	var doc map[string]interface{}
	if err := json.Unmarshal(bundle, &doc); err != nil {
		t.Fatal(err)
	}
	doc["public_key"] = base64.StdEncoding.EncodeToString(make([]byte, 10))
	badLen, _ := json.Marshal(doc)
	if _, err := ParseRecipientPublic(badLen); err == nil {
		t.Error("ParseRecipientPublic accepted wrong public key length")
	}
	if _, err := ParseRecipientPublic(bytes.Repeat([]byte{' '}, maxRecipientJSONSize+1)); err == nil {
		t.Error("ParseRecipientPublic accepted oversized JSON")
	}
}

func TestA2VaultKeyIsolationAndRecipientSeeds(t *testing.T) {
	v1, r1, _ := a2TestVault(t, "ArgoSeal A2 vault identity one")
	defer v1.Close()
	v2, r2, _ := a2TestVault(t, "ArgoSeal A2 vault identity two")
	defer v2.Close()
	v3, r3, _ := a2TestVault(t, "ArgoSeal A2 vault identity three")
	defer v3.Close()
	var archive bytes.Buffer
	plain := bytes.Repeat([]byte("A2 multi-recipient slot payload\n"), 40)
	h, err := A2Seal(&archive, bytes.NewReader(plain), []*RecipientPublic{r1, r2}, &A2SealOptions{Codec: T1CodecAuto})
	if err != nil {
		t.Fatal(err)
	}
	if h.SlotCount != 2 || len(archive.Bytes()) < A2HeaderSize(2) {
		t.Fatalf("multi-recipient header: %+v", h)
	}
	for i, v := range []*Vault{v1, v2} {
		var out bytes.Buffer
		if _, err := A2Open(&out, bytes.NewReader(archive.Bytes()), v, nil); err != nil {
			t.Fatalf("recipient %d cannot open: %v", i, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("recipient %d plaintext mismatch", i)
		}
	}
	var out bytes.Buffer
	if _, err := A2Open(&out, bytes.NewReader(archive.Bytes()), v3, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("third vault opened archive: %v", err)
	}
	if out.Len() != 0 {
		t.Error("unauthorized recipient got plaintext")
	}
	// Fixed-seed X-Wing identities must reproduce the same public key and hint.
	seed1 := make([]byte, 32)
	for i := range seed1 {
		seed1[i] = byte(0x20 + i)
	}
	dkA, _ := xwing.NewKeyFromSeed(seed1)
	dkB, _ := xwing.NewKeyFromSeed(seed1)
	if !bytes.Equal(dkA.EncapsulationKey(), dkB.EncapsulationKey()) {
		t.Error("fixed seed did not reproduce X-Wing public key")
	}
	fixedHint := a2RecipientHint(dkA.EncapsulationKey())
	if fixedHint == r3.Hint {
		t.Error("fixed seed hint unexpectedly equals random vault hint")
	}
}
