package argoseal

import (
	"bytes"
	"errors"
	"testing"
)

func a2TestVault(t *testing.T, pass string) (*Vault, *RecipientPublic, []byte) {
	t.Helper()
	vb, rec, err := CreateVault([]byte(pass), Params{MemoryKiB: 64, Time: 1, Threads: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseVault(vb, []byte(pass), nil)
	if err != nil {
		t.Fatal(err)
	}
	return v, rec, vb
}

func TestA2BasicVaultAndArchiveRoundTrip(t *testing.T) {
	v, rec, _ := a2TestVault(t, "ArgoSeal A2 basic passphrase")
	defer v.Close()
	var b bytes.Buffer
	plain := bytes.Repeat([]byte("A2 basic roundtrip payload\n"), 1000)
	h, err := A2Seal(&b, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto})
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != A2Version || h.Suite != A2SuiteStable || h.SlotCount != 1 || h.HeaderLen != uint32(A2HeaderSize(1)) {
		t.Fatalf("unexpected header: %+v", h)
	}
	var out bytes.Buffer
	if _, err := A2Open(&out, bytes.NewReader(b.Bytes()), v, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("A2 roundtrip mismatch")
	}
	ins, err := A2Inspect(bytes.NewReader(b.Bytes()), nil)
	if err != nil || ins.Suite != A2SuiteStable || ins.SlotCount != 1 {
		t.Fatalf("A2Inspect: %+v err=%v", ins, err)
	}
	if _, err := T1Open(&bytes.Buffer{}, bytes.NewReader(b.Bytes()), nil, nil, nil); err == nil {
		t.Fatal("T1Open accepted A2")
	}
	var x bytes.Buffer
	xh, err := A2XSeal(&x, bytes.NewReader(plain), []*RecipientPublic{rec}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if xh.Suite != A2SuiteTensor || xh.TransformID != A2TransformT64V2 {
		t.Fatalf("unexpected A2X header: %+v", xh)
	}
	out.Reset()
	if _, err := A2XOpen(&out, bytes.NewReader(x.Bytes()), v, nil); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("A2X roundtrip: err=%v", err)
	}
	out.Reset()
	if _, err := A2Open(&out, bytes.NewReader(x.Bytes()), v, nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("A2Open accepted A2X: %v", err)
	}
	if _, err := A2XOpen(&out, bytes.NewReader(b.Bytes()), v, nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("A2XOpen accepted A2: %v", err)
	}
}
