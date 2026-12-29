package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractStagingFailureAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"read failure", io.ErrUnexpectedEOF},
		{"canceled adapter", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			target := filepath.Join(parent, "out")
			err := extractWithStaging(target, func(staging string) error {
				if err := os.WriteFile(filepath.Join(staging, "member.txt"), []byte("partially extracted"), 0600); err != nil {
					return err
				}
				return tc.err
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed extraction published the target: %v", err)
			}
			requireNoStaging(t, parent)
		})
	}
}

func TestExtractStagingCommitCollisionPreservesDestination(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "out")
	const existing = "existing destination"
	err := extractWithStaging(target, func(staging string) error {
		if err := os.WriteFile(filepath.Join(staging, "member.txt"), []byte("extracted"), 0600); err != nil {
			return err
		}
		return os.WriteFile(target, []byte(existing), 0600)
	})
	if err == nil {
		t.Fatal("commit unexpectedly replaced a concurrent destination")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != existing {
		t.Fatalf("concurrent destination changed: got %q, err %v", got, err)
	}
	requireNoStaging(t, parent)
}

type failingLensOutput struct {
	prefix []byte
}

func (w *failingLensOutput) Write(p []byte) (int, error) {
	n := min(8, len(p))
	w.prefix = append(w.prefix, p[:n]...)
	return n, io.ErrClosedPipe
}

func TestLensVerifiedOutputWriteFailure(t *testing.T) {
	f := lensTestDefaultFixture(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"text", []string{"--query", "alpha"}},
		{"json", []string{"--query", "alpha", "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &failingLensOutput{}
			var stderr bytes.Buffer
			if code := run(f.argv(tc.args...), out, &stderr); code != exitIO {
				t.Fatalf("exit = %d, want %d, stderr = %s", code, exitIO, stderr.String())
			}
			if len(out.prefix) == 0 {
				t.Fatal("test did not reach verified output")
			}
		})
	}
}
