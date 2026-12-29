# Local sevenzip fork for CTZIP

This directory is `github.com/bodgit/sevenzip` **v1.6.5** (upstream commit
`dcfc72a0ee9f527c55521f44ffdf1c31b732e256`, module sum
`h1:7H7BxgmeX0j6UX42lH+KXQ92WgMQJ49DoocFdfHbCng=`) plus the changes in
[`HARDENING.patch`](HARDENING.patch). It is wired up with
`replace github.com/bodgit/sevenzip => ./third_party/sevenzip` in
`argoseal/go.mod`, so `go mod vendor` regenerates the vendored copy from this
directory. Do not edit `vendor/github.com/bodgit/sevenzip` directly.

## Changes

- `internal/dictcap/dictcap.go` adds the fixed 64 MiB LZMA/LZMA2 dictionary
  limit and its `ErrDictionaryTooLarge` sentinel.
- `internal/lzma2/reader.go` decodes LZMA2 properties into a `uint64` size and
  rejects a dictionary above 64 MiB before constructing the ulikunitz/xz
  `Reader2Config`; the over-limit dictionary is never allocated.
- `internal/lzma/reader.go` preflights the 5-byte classic LZMA properties and
  uses `lzma.ReaderConfig{DictCap: 64 MiB}`. In ulikunitz/xz `DictCap` is an
  upper bound: an encoded dictionary above it is rejected (never shrunk), and
  an accepted stream is decoded with the dictionary size declared by the
  stream.
- `hardening.go` re-exports the limit, sentinel and two property-decoding
  helpers for CTZIP tests and error classification.
- `internal/lzma/hardening_test.go` and `internal/lzma2/hardening_test.go` test
  boundary decoding and constructor rejection without allocating a large
  dictionary.

The upstream AES-256 7z KDF cap (`internal/aes7z/key.go`,
`maxCyclesPower = 24`) is already present in v1.6.5 and is unchanged. [RESOURCE-BUDGET.patch](RESOURCE-BUDGET.patch) adds a 64 MiB limit on a
single PPMd model and a 128 MiB budget for the sum of LZMA/LZMA2 dictionaries
and PPMd models declared by one compressed stream. The stream check runs
before constructing any of its decoders and also covers encoded headers.
It does not include other codec allocations, metadata, cached readers from
other streams, or CPU time.

## Reproduce / restore

From this directory:

```text
go test -count=1 -v ./internal/lzma ./internal/lzma2
```

From `argoseal/` after changing the fork:

```text
go mod tidy
go mod vendor
go test -mod=vendor -count=1 ./...
go vet -mod=vendor ./...
```

To rebuild the fork from upstream: download
`github.com/bodgit/sevenzip@v1.6.5`, copy the module into an empty
`third_party/sevenzip`, then run `git apply -p1 HARDENING.patch` followed by `git apply -p1 RESOURCE-BUDGET.patch` inside it.
To restore upstream entirely: remove the `github.com/bodgit/sevenzip` replace
directive, delete this directory, and run `go mod tidy` followed by
`go mod vendor`.
