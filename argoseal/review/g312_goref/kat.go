package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fixed G3.12 T6 KAT inputs. These are byte patterns, not secrets and not
// claims about X-Wing security.
func fixedKATInputs() (ss1, ss2, ctx, nonce, x []byte) {
	ss1 = make([]byte, ssSize)
	ss2 = make([]byte, ssSize)
	ctx = make([]byte, ctxSize)
	nonce = make([]byte, nonceSize)
	x = make([]byte, xSize)
	for i := range ss1 {
		ss1[i] = byte(i) // 00..1f
	}
	for i := range ss2 {
		ss2[i] = byte(0x20 + i) // 20..3f
	}
	for i := range ctx {
		ctx[i] = byte(i) // 00..21
	}
	for i := range nonce {
		nonce[i] = byte(0x40 + i) // 40..57
	}
	for i := range x {
		x[i] = byte(i) // 00..7f
	}
	return ss1, ss2, ctx, nonce, x
}

type katInputs struct {
	SS1   string `json:"ss1"`
	SS2   string `json:"ss2"`
	Ctx   string `json:"ctx"`
	Nonce string `json:"nonce"`
	X     string `json:"x"`
}

type katOutputs struct {
	KRaw string `json:"k_raw"`
	KPad string `json:"k_pad"`
	KTag string `json:"k_tag"`
	KAK  string `json:"k_ak"`
	Pad  string `json:"pad"`
	C    string `json:"c"`
	T    string `json:"t"`
	KIn  string `json:"k_in"`
	KOut string `json:"k_out"`
}

type katDocument struct {
	Name           string            `json:"name"`
	Status         string            `json:"status"`
	SpecVersion    string            `json:"spec_version"`
	Spec           string            `json:"spec"`
	IntegerEnc     string            `json:"integer_encoding"`
	Labels         map[string]string `json:"labels"`
	Inputs         katInputs         `json:"inputs"`
	Outputs        katOutputs        `json:"outputs"`
	OutputSHA256   map[string]string `json:"output_sha256"`
	CoreSHA256     string            `json:"core_sha256"`
	CoreDigestNote string            `json:"core_digest_note"`
}

func hexBytes(b []byte) string { return hex.EncodeToString(b) }

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// FixedKATDocument builds a deterministic JSON-serializable KAT document. It
// contains no timestamps, environment details or random values.
func FixedKATDocument() (katDocument, error) {
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		return katDocument{}, err
	}
	outputs := []struct {
		name string
		data []byte
	}{
		{"k_raw", r.Keys.KRaw[:]},
		{"k_pad", r.Keys.KPad[:]},
		{"k_tag", r.Keys.KTag[:]},
		{"k_ak", r.Keys.KAK[:]},
		{"pad", r.Pad[:]},
		{"c", r.C[:]},
		{"t", r.T[:]},
		{"k_in", r.KIn[:]},
		{"k_out", r.KOut[:]},
	}
	doc := katDocument{
		Name:        "H512-G3.12-GOREF-KAT-v1",
		Status:      "RESEARCH REFERENCE ONLY; G4 OPEN; suite 6 not frozen; not production",
		SpecVersion: "canonical-v1.1",
		Spec:        "G3.12_H512_SPEC.md canonical-v1.1 (formulas/labels equal G3.11 v1; T6 task-fixed tuple; ctx is supplied directly, no HBIND/X-Wing/envelope)",
		IntegerEnc:  "unsigned big-endian: BE16 slot index in ctx (supplied), BE32 Pad counter 0 then 1, full 64-byte tags",
		Labels: map[string]string{
			"L_H512_PADKEY": labelPadKey,
			"L_H512_TAGKEY": labelTagKey,
			"L_H512_AK":     labelAK,
			"L_H512_PAD":    labelPad,
			"L_H512_TAG":    labelTag,
		},
		Inputs: katInputs{
			SS1: hexBytes(ss1), SS2: hexBytes(ss2), Ctx: hexBytes(ctx),
			Nonce: hexBytes(nonce), X: hexBytes(x),
		},
		Outputs: katOutputs{
			KRaw: hexBytes(r.Keys.KRaw[:]), KPad: hexBytes(r.Keys.KPad[:]),
			KTag: hexBytes(r.Keys.KTag[:]), KAK: hexBytes(r.Keys.KAK[:]),
			Pad: hexBytes(r.Pad[:]), C: hexBytes(r.C[:]), T: hexBytes(r.T[:]),
			KIn: hexBytes(r.KIn[:]), KOut: hexBytes(r.KOut[:]),
		},
		OutputSHA256:   make(map[string]string, len(outputs)),
		CoreDigestNote: "SHA-256 of k_raw||k_pad||k_tag||k_ak||pad||c||t||k_in||k_out in the listed order",
	}
	core := make([]byte, 0, 64+64+64+32+128+128+64+64+64)
	for _, o := range outputs {
		doc.OutputSHA256[o.name] = sha256Hex(o.data)
		core = append(core, o.data...)
	}
	doc.CoreSHA256 = sha256Hex(core)
	return doc, nil
}
