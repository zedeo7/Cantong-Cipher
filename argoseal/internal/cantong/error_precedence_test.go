package cantong

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"argoseal"
)

// footerTamperedCopy writes a copy of src whose only difference is one bit
// inside the final 16-byte A2 Footer AEAD tag. The CTP1/xz/tar payload, all
// data-record tags and the A2 Header are untouched.
func footerTamperedCopy(t *testing.T, src, dst string) {
	t.Helper()
	good, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if len(good) <= 16 {
		t.Fatalf("archive %s too short to hold a Footer tag: %d bytes", src, len(good))
	}
	bad := append([]byte(nil), good...)
	bad[len(bad)-5] ^= 0x01
	if !bytes.Equal(bad[:len(bad)-16], good[:len(good)-16]) {
		t.Fatalf("test bug: bytes outside the final Footer tag changed")
	}
	if bytes.Equal(bad, good) {
		t.Fatalf("test bug: Footer tag was not changed")
	}
	if err := os.WriteFile(dst, bad, 0644); err != nil {
		t.Fatalf("write tampered archive %s: %v", dst, err)
	}
}

// TestEarlyExtractorFailuresSurfaceFooterAuthentication is the F-01 regression
// test. A2Open's io.Copy error path calls r.Close but discards Close's error.
// If an extractor closes the pipe when it rejects an early tar entry (or when
// CTP1/xz/--max-output stops it), A2Open's write fails and a tampered Footer is
// never reported. unpackStream now drains the remaining plaintext to let
// A2Open reach its normal Close/Footer validation instead.
//
// The 2 MiB pseudo-random payload makes the opaque xz stream span more than one
// 1 MiB A2 record, so A2Open still has bytes left to write when the extractor
// stops early. Each row runs the same malformed payload twice: with an intact
// Footer it keeps its original exit code, and with only the Footer tag flipped
// it must report exit 3 and leave no OUT_DIR or staging directory.
func TestEarlyExtractorFailuresSurfaceFooterAuthentication(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	recipients := []*argoseal.RecipientPublic{tv.recipient}

	noise := make([]byte, 2<<20)
	if _, err := rand.New(rand.NewSource(0x43545031)).Read(noise); err != nil {
		t.Fatalf("generate noise: %v", err)
	}
	validTar := buildTestTar(t, []testTarEntry{
		{name: "a.txt", typeflag: tar.TypeReg, body: []byte("valid payload\n")},
		{name: "noise.bin", typeflag: tar.TypeReg, body: noise},
	})
	unsafeTar := buildTestTar(t, []testTarEntry{
		{name: "../escape.txt", typeflag: tar.TypeReg, body: []byte("escape")},
		{name: "noise.bin", typeflag: tar.TypeReg, body: noise},
	})

	compress := func(t *testing.T, data []byte) []byte {
		t.Helper()
		var b bytes.Buffer
		xw, err := newXZWriter(&b, 1)
		if err != nil {
			t.Fatalf("newXZWriter: %v", err)
		}
		if _, err := xw.Write(data); err != nil {
			t.Fatalf("xz Write: %v", err)
		}
		if err := xw.Close(); err != nil {
			t.Fatalf("xz Close: %v", err)
		}
		return b.Bytes()
	}
	validXZ := compress(t, validTar)

	validArc := filepath.Join(dir, "valid.ctar")
	sealTarXZ(t, validArc, validTar, recipients)
	validPayload := openA2Payload(t, validArc, tv.vaultPath, testPass)
	if len(validPayload) <= argoseal.A2ChunkSize {
		t.Fatalf("fixture too small: opaque payload is %d bytes; need more than one A2 chunk", len(validPayload))
	}
	tarLen := uint64(len(decodeCTP1Tar(t, validPayload)))

	unsafeArc := filepath.Join(dir, "unsafe.ctar")
	sealTarXZ(t, unsafeArc, unsafeTar, recipients)
	unsafePayload := openA2Payload(t, unsafeArc, tv.vaultPath, testPass)
	if len(unsafePayload) <= argoseal.A2ChunkSize {
		t.Fatalf("unsafe fixture too small: opaque payload is %d bytes", len(unsafePayload))
	}

	// CTP1/xz payloads that fail before the tar decoder runs, while A2Open still
	// has more than one chunk of plaintext to write.
	badCTP1Arc := filepath.Join(dir, "bad-ctp1.ctar")
	badCTP1Payload := ctp1Payload(t, ctp1CodecXZ, validXZ)
	badCTP1Payload[0] = 'X' // break the "CTP1" magic; everything else stays valid
	sealRawPayload(t, badCTP1Arc, badCTP1Payload, recipients)

	badXZArc := filepath.Join(dir, "bad-xz.ctar")
	badXZPayload := ctp1Payload(t, ctp1CodecXZ, validXZ)
	badXZPayload[ctp1HeaderSize] ^= 0x01 // break the xz stream header magic
	sealRawPayload(t, badXZArc, badXZPayload, recipients)

	validTampered := filepath.Join(dir, "valid-tampered.ctar")
	unsafeTampered := filepath.Join(dir, "unsafe-tampered.ctar")
	badCTP1Tampered := filepath.Join(dir, "bad-ctp1-tampered.ctar")
	badXZTampered := filepath.Join(dir, "bad-xz-tampered.ctar")
	footerTamperedCopy(t, validArc, validTampered)
	footerTamperedCopy(t, unsafeArc, unsafeTampered)
	footerTamperedCopy(t, badCTP1Arc, badCTP1Tampered)
	footerTamperedCopy(t, badXZArc, badXZTampered)

	runUnpack := func(t *testing.T, arc, name string, want int, extra ...string) cliResult {
		t.Helper()
		out := filepath.Join(dir, name+".out")
		args := append([]string{"unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath}, extra...)
		res := requireExit(t, want, args...)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
		return res
	}

	t.Run("control-valid-noise-archive", func(t *testing.T) {
		out := filepath.Join(dir, "control.out")
		mustCLI(t, "unpack", "-i", validArc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		snap := treeSnapshot{
			files: map[string][]byte{"a.txt": []byte("valid payload\n"), "noise.bin": noise},
			dirs:  map[string]struct{}{},
		}
		verifyRestoredTree(t, out, snap)
		assertNoStaging(t, dir)

		res := runUnpack(t, validTampered, "control-tampered", 3)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("valid archive + tampered Footer should be reported as authentication failure, got %q", res.stderr)
		}
	})

	t.Run("unsafe-tar-entry", func(t *testing.T) {
		res := runUnpack(t, unsafeArc, "unsafe-intact", 6)
		if !strings.Contains(res.stderr, "策略拒绝") {
			t.Errorf("intact Footer + unsafe tar should remain a policy rejection (exit 6), got %q", res.stderr)
		}
		res = runUnpack(t, unsafeTampered, "unsafe-tampered", 3)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("tampered Footer must win over the unsafe tar entry (exit 3), got %q", res.stderr)
		}
	})

	t.Run("bad-ctp1-header", func(t *testing.T) {
		res := runUnpack(t, badCTP1Arc, "bad-ctp1-intact", 4)
		if strings.Contains(res.stderr, "认证失败") {
			t.Errorf("intact Footer + bad CTP1 header should stay a format error, got %q", res.stderr)
		}
		res = runUnpack(t, badCTP1Tampered, "bad-ctp1-tampered", 3)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("tampered Footer must win over the bad CTP1 header (exit 3), got %q", res.stderr)
		}
	})

	t.Run("malformed-xz-stream", func(t *testing.T) {
		res := runUnpack(t, badXZArc, "bad-xz-intact", 4)
		if strings.Contains(res.stderr, "认证失败") {
			t.Errorf("intact Footer + bad xz stream should stay a format error, got %q", res.stderr)
		}
		res = runUnpack(t, badXZTampered, "bad-xz-tampered", 3)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("tampered Footer must win over the xz error (exit 3), got %q", res.stderr)
		}
	})

	t.Run("max-output-limit", func(t *testing.T) {
		limit := strconv.FormatUint(tarLen-1, 10)
		res := runUnpack(t, validArc, "limit-intact", 7, "--max-output", limit)
		if strings.Contains(res.stderr, "认证失败") {
			t.Errorf("intact Footer + --max-output limit should stay a resource error, got %q", res.stderr)
		}
		res = runUnpack(t, validTampered, "limit-tampered", 3, "--max-output", limit)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("tampered Footer must win over the extraction limit (exit 3), got %q", res.stderr)
		}
	})
}

// TestCombineUnpackErrors pins the error hierarchy directly, including the
// local CLI-error cases that are awkward to provoke through the CLI.
func TestCombineUnpackErrors(t *testing.T) {
	auth := fmt.Errorf("A2 Footer: %w", argoseal.ErrAuthentication)
	policy := fmt.Errorf("%w: unsafe tar entry", argoseal.ErrUnsafeArchive)
	collision := fmt.Errorf("%w: duplicate entry", argoseal.ErrArchiveCollision)
	format := fmt.Errorf("%w: bad CTP1 header", argoseal.ErrFormat)
	limit := fmt.Errorf("%w: tar stream exceeds --max-output", argoseal.ErrResourceLimit)
	truncated := fmt.Errorf("%w: A2 stream ends before Footer", argoseal.ErrTruncated)

	tests := []struct {
		name      string
		streamErr error
		decErr    error
		want      error
	}{
		{"both-nil-is-success", nil, nil, nil},
		{"auth-beats-policy", policy, auth, argoseal.ErrAuthentication},
		{"auth-beats-collision", collision, auth, argoseal.ErrAuthentication},
		{"auth-beats-format", format, auth, argoseal.ErrAuthentication},
		{"auth-beats-limit", limit, auth, argoseal.ErrAuthentication},
		{"auth-without-extractor-error-is-returned", nil, auth, argoseal.ErrAuthentication},
		{"policy-with-intact-footer-stays-policy", policy, nil, argoseal.ErrUnsafeArchive},
		{"policy-stays-primary-over-non-auth-a2-error", policy, limit, argoseal.ErrUnsafeArchive},
		{"format-with-intact-footer-stays-format", format, nil, argoseal.ErrFormat},
		{"a2-error-beats-format-symptom", format, limit, argoseal.ErrResourceLimit},
		{"limit-with-intact-footer-stays-limit", limit, nil, argoseal.ErrResourceLimit},
		{"a2-truncation-beats-format-symptom", format, truncated, argoseal.ErrTruncated},
		{"a2-truncation-without-extractor-error", nil, truncated, argoseal.ErrTruncated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := combineUnpackErrors(tc.streamErr, tc.decErr)
			if tc.want == nil {
				if got != nil {
					t.Fatalf("combineUnpackErrors = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("combineUnpackErrors = %v, want an error matching %v", got, tc.want)
			}
		})
	}

	local := ioErr("staging write failed")
	if got := combineUnpackErrors(local, limit); got != local {
		t.Errorf("local CLI error should stay primary over a non-auth A2 error during drain; got %v", got)
	}
	if got := combineUnpackErrors(local, nil); got != local {
		t.Errorf("local CLI error with intact Footer should be returned; got %v", got)
	}
	if got := combineUnpackErrors(local, auth); !errors.Is(got, argoseal.ErrAuthentication) {
		t.Errorf("A2 authentication failure must beat even a local CLI error; got %v", got)
	}
}
