module argoseal

go 1.25.0

require (
	filippo.io/mlkem768 v0.0.0-20260214141301-2e7bebc7d88d
	github.com/klauspost/compress v1.19.0
	golang.org/x/crypto v0.46.0
	golang.org/x/sys v0.40.0
	golang.org/x/text v0.40.0
)

require (
	github.com/bodgit/sevenzip v1.6.5
	github.com/lxn/walk v0.0.0-20210112085537-c389da54e794
	github.com/lxn/win v0.0.0-20210218163916-a377121e959e
	github.com/nwaples/rardecode/v2 v2.4.6
	github.com/ulikunitz/xz v0.5.18
	github.com/yeka/zip v0.0.0-20231116150916-03d6312748a9
)

require (
	github.com/andybalholm/brotli v1.2.2 // indirect
	github.com/bodgit/plumbing v1.3.0 // indirect
	github.com/bodgit/windows v1.0.1 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/pierrec/lz4/v4 v4.1.27 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/stangelandcl/ppmd v0.1.1 // indirect
	go4.org v0.0.0-20260112195520-a5071408f32f // indirect
	gopkg.in/Knetic/govaluate.v3 v3.0.0 // indirect
)

replace (
	github.com/bodgit/sevenzip => ./third_party/sevenzip
	github.com/yeka/zip => ./third_party/yeka-zip
)
