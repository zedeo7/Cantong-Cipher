// Independent review helper. It only creates review fixtures; it does not
// import or modify any production file.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"argoseal"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const pass = "independent cantong review passphrase 2026"

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func setup(dir string) {
	params, err := argoseal.ProfileParams("fast")
	must(err)
	vb, r, err := argoseal.CreateVault([]byte(pass), params, nil)
	must(err)
	must(os.MkdirAll(dir, 0700))
	must(os.WriteFile(filepath.Join(dir, "alice.avlt"), vb, 0600))
	rb, err := r.Marshal()
	must(err)
	must(os.WriteFile(filepath.Join(dir, "alice.recipient.json"), append(rb, '\n'), 0644))
	must(os.WriteFile(filepath.Join(dir, "alice.pass"), []byte(pass+"\r\n"), 0600))
}

func makeBad(dir string) {
	rb, err := os.ReadFile(filepath.Join(dir, "alice.recipient.json"))
	must(err)
	r, err := argoseal.ParseRecipientPublic(rb)
	must(err)
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	// Unsafe entry comes first, so extraction stops before draining the rest.
	h := &tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len("escape")), Format: tar.FormatPAX}
	must(tw.WriteHeader(h))
	_, err = tw.Write([]byte("escape"))
	must(err)
	noise := make([]byte, 2<<20)
	_, err = rand.Read(noise)
	must(err)
	h = &tar.Header{Name: "noise.bin", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(noise)), Format: tar.FormatUSTAR}
	must(tw.WriteHeader(h))
	_, err = tw.Write(noise)
	must(err)
	must(tw.Close())
	var xb bytes.Buffer
	xw, err := (xz.WriterConfig{DictCap: 1 << 20, BufSize: 4096, Matcher: lzma.HashTable4}).NewWriter(&xb)
	must(err)
	_, err = xw.Write(tb.Bytes())
	must(err)
	must(xw.Close())
	payload := append([]byte{'C', 'T', 'P', '1', 1, 1, 0, 0, 0, 0}, xb.Bytes()...)
	var ab bytes.Buffer
	_, err = argoseal.A2Seal(&ab, bytes.NewReader(payload), []*argoseal.RecipientPublic{r}, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw})
	must(err)
	good := ab.Bytes()
	must(os.WriteFile(filepath.Join(dir, "unsafe-good-footer.ctar"), good, 0600))
	bad := append([]byte(nil), good...)
	bad[len(bad)-7] ^= 0x01
	must(os.WriteFile(filepath.Join(dir, "unsafe-bad-footer.ctar"), bad, 0600))
	fmt.Printf("tar=%d payload=%d archive=%d footer-tamper-offset=%d\n", tb.Len(), len(payload), len(good), len(bad)-7)
}

func inspect(dir string) {
	vb, err := os.ReadFile(filepath.Join(dir, "alice.avlt"))
	must(err)
	v, err := argoseal.ParseVault(vb, []byte(pass), nil)
	must(err)
	defer v.Close()
	ap := filepath.Join(dir, "valid.ctar")
	f, err := os.Open(ap)
	must(err)
	h, err := argoseal.A2Inspect(f, nil)
	must(err)
	fmt.Printf("A2: version=%d suite=%d payload_kind=%d transform=%d slots=%d header_len=%d\n", h.Version, h.Suite, h.PayloadKind, h.TransformID, h.SlotCount, h.HeaderLen)
	_, err = f.Seek(0, io.SeekStart)
	must(err)
	var p bytes.Buffer
	_, err = argoseal.A2Open(&p, f, v, nil)
	must(err)
	f.Close()
	pb := p.Bytes()
	fmt.Printf("opaque payload=%d first10=%s\n", len(pb), hex.EncodeToString(pb[:10]))
	xr, err := (xz.ReaderConfig{DictCap: 32 << 20, SingleStream: true}).NewReader(bytes.NewReader(pb[10:]))
	must(err)
	tb, err := io.ReadAll(xr)
	must(err)
	tr := tar.NewReader(bytes.NewReader(tb))
	for {
		th, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(err)
		fmt.Printf("tar: %q type=%c size=%d mode=%o uid=%d gid=%d mtime=%s format=%v\n", th.Name, th.Typeflag, th.Size, th.Mode, th.Uid, th.Gid, th.ModTime.UTC().Format("2006-01-02T15:04:05Z"), th.Format)
	}
	fmt.Printf("decoded tar bytes=%d\n", len(tb))
}

func main() {
	cmd := flag.String("cmd", "", "setup | make-bad | inspect")
	dir := flag.String("dir", ".", "fixture directory")
	flag.Parse()
	switch *cmd {
	case "setup":
		setup(*dir)
	case "make-bad":
		makeBad(*dir)
	case "inspect":
		inspect(*dir)
	default:
		panic("unknown -cmd")
	}
}
