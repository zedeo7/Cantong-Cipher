package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"argoseal"
	"argoseal/internal/cantong"
	"argoseal/internal/privatefs"

	yeka "github.com/yeka/zip"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	ctk1Magic                 = "CTK1"
	ctk1Version               = 1
	ctk1ContainerPortableZIP  = 1
	ctk1KeySize               = 32
	ctk1ExportIDSize          = 16
	ctk1FixedSize             = 132
	ctk1EntryPrefixSize       = 48
	maxPortableManifestBytes  = 128 << 20
	maxPortableCapsulePayload = ctk1FixedSize + maxPortableManifestBytes
	maxRecipientJSONSize      = 16 << 10
)

const (
	manifestKindFile byte = 1
	manifestKindDir  byte = 2
)

// CTK1 wire layout (all integers are unsigned big-endian, byte offsets):
//
//	 0..3   magic "CTK1"
//	 4      version = 1
//	 5      container_type = 1 (portable ZIP, WinZip AES-256 AE-2)
//	 6      flags = 0
//	 7      bridge_key_len = 32
//	 8..11  reserved, zero
//	12..27  export_id, 16 CSPRNG bytes
//	28..35  created_unix, seconds since Unix epoch (hint only)
//	36..43  expires_unix, 0 = no hint (never enforced offline)
//	44..51  entry_count (files + directories)
//	52..59  total_file_bytes (sum of regular-file sizes)
//	60..63  manifest_len in bytes
//	64..67  reserved2, zero
//	68..99  bridge_key, 32 bytes
//	100..131 SHA-256(manifest bytes)
//	132..   manifest bytes
//
// Every manifest entry is:
//
//	0      kind (1=file, 2=directory)
//	1..2   name_len (uint16, >0, <=1024)
//	3..7   reserved, zero
//	8..15  size (uint64; directories must be zero)
//	16..47 SHA-256 of file content (directories must be all zero)
//	48..   name_len bytes of UTF-8; NFC, '/'-relative, validated by
//	       cantong.ValidateEntryName. Directory names have no trailing slash.
type manifestEntry struct {
	Kind   byte
	Name   string
	Size   uint64
	SHA256 [32]byte
}

type ctk1 struct {
	ExportID [ctk1ExportIDSize]byte
	Created  uint64
	Expires  uint64
	Key      [ctk1KeySize]byte
	Entries  []manifestEntry
}

func manifestCollisionKey(name string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(name)))
}

func encodeCTK1(c *ctk1) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("ctzip: nil CTK1")
	}
	if len(c.Entries) > 1_000_000 {
		return nil, wrappedResource("CTK1 清单条目数超过上限")
	}
	var manifest bytes.Buffer
	seen := make(map[string]byte, len(c.Entries))
	kinds := make(map[string]byte, len(c.Entries))
	var total uint64
	for _, en := range c.Entries {
		if en.Kind != manifestKindFile && en.Kind != manifestKindDir {
			return nil, wrappedFormat("CTK1 清单条目类型无效")
		}
		isDir := en.Kind == manifestKindDir
		name, err := cantong.ValidateEntryName(en.Name, isDir)
		if err != nil {
			return nil, err
		}
		if name != en.Name {
			return nil, wrappedFormat("CTK1 清单名称不是规范形式")
		}
		if len(name) > 65535 {
			return nil, wrappedFormat("CTK1 清单名称过长")
		}
		key := manifestCollisionKey(name)
		if _, exists := seen[key]; exists {
			return nil, wrappedFormat("CTK1 清单存在重复/大小写折叠冲突名称")
		}
		seen[key] = 1
		kinds[key] = en.Kind
		if isDir {
			if en.Size != 0 || en.SHA256 != ([32]byte{}) {
				return nil, wrappedFormat("CTK1 目录条目的大小/摘要必须为零")
			}
		} else {
			if en.Size > math.MaxInt64 {
				return nil, wrappedFormat("CTK1 文件条目大小超过平台上限")
			}
			if total > math.MaxUint64-en.Size {
				return nil, wrappedFormat("CTK1 文件总大小溢出")
			}
			total += en.Size
		}
		var p [ctk1EntryPrefixSize]byte
		p[0] = en.Kind
		binary.BigEndian.PutUint16(p[1:3], uint16(len(name)))
		binary.BigEndian.PutUint64(p[8:16], en.Size)
		copy(p[16:48], en.SHA256[:])
		manifest.Write(p[:])
		manifest.WriteString(name)
		if manifest.Len() > maxPortableManifestBytes {
			return nil, wrappedResource("CTK1 清单超过 %d 字节上限", maxPortableManifestBytes)
		}
	}
	// A file path must never also be a parent directory of another entry.
	for _, en := range c.Entries {
		parts := strings.Split(en.Name, "/")
		prefix := ""
		for i := 0; i < len(parts)-1; i++ {
			if i == 0 {
				prefix = parts[i]
			} else {
				prefix += "/" + parts[i]
			}
			if k, ok := kinds[manifestCollisionKey(prefix)]; ok && k != manifestKindDir {
				return nil, wrappedFormat("CTK1 清单把文件用作父目录")
			}
		}
	}
	if len(c.Key) != ctk1KeySize || c.Key == ([ctk1KeySize]byte{}) {
		return nil, wrappedFormat("CTK1 Bridge Key 长度无效或全零")
	}
	if manifest.Len() > math.MaxUint32 {
		return nil, wrappedResource("CTK1 清单过长")
	}
	m := manifest.Bytes()
	sum := sha256.Sum256(m)
	out := make([]byte, ctk1FixedSize+len(m))
	copy(out[0:4], ctk1Magic)
	out[4] = ctk1Version
	out[5] = ctk1ContainerPortableZIP
	out[6] = 0
	out[7] = ctk1KeySize
	copy(out[12:28], c.ExportID[:])
	binary.BigEndian.PutUint64(out[28:36], c.Created)
	binary.BigEndian.PutUint64(out[36:44], c.Expires)
	binary.BigEndian.PutUint64(out[44:52], uint64(len(c.Entries)))
	binary.BigEndian.PutUint64(out[52:60], total)
	binary.BigEndian.PutUint32(out[60:64], uint32(len(m)))
	copy(out[68:100], c.Key[:])
	copy(out[100:132], sum[:])
	copy(out[132:], m)
	return out, nil
}

func parseCTK1(b []byte) (*ctk1, error) {
	if len(b) < ctk1FixedSize || len(b) > maxPortableCapsulePayload {
		return nil, wrappedFormat("CTK1 长度无效")
	}
	if string(b[0:4]) != ctk1Magic {
		return nil, wrappedFormat("胶囊载荷不以 CTK1 魔数开始（不是 .ctar/CTP1，也不回退）")
	}
	if b[4] != ctk1Version {
		return nil, wrappedUnsupported("不支持的 CTK1 version %d", b[4])
	}
	if b[5] != ctk1ContainerPortableZIP {
		return nil, wrappedUnsupported("不支持的 CTK1 container_type %d", b[5])
	}
	if b[6] != 0 {
		return nil, wrappedFormat("CTK1 flags 非零")
	}
	if b[7] != ctk1KeySize {
		return nil, wrappedFormat("CTK1 bridge_key_len 不是 %d", ctk1KeySize)
	}
	for _, x := range b[8:12] {
		if x != 0 {
			return nil, wrappedFormat("CTK1 保留字段非零")
		}
	}
	for _, x := range b[64:68] {
		if x != 0 {
			return nil, wrappedFormat("CTK1 保留字段非零")
		}
	}
	manifestLen := binary.BigEndian.Uint32(b[60:64])
	if int(manifestLen) != len(b)-ctk1FixedSize {
		return nil, wrappedFormat("CTK1 manifest_len 与载荷长度不符")
	}
	manifest := b[ctk1FixedSize:]
	wantSum := sha256.Sum256(manifest)
	if !bytes.Equal(wantSum[:], b[100:132]) {
		return nil, wrappedFormat("CTK1 清单 SHA-256 与头不符")
	}
	count := binary.BigEndian.Uint64(b[44:52])
	if count > 1_000_000 || count > uint64(len(manifest)/ctk1EntryPrefixSize) {
		return nil, wrappedFormat("CTK1 entry_count 与清单长度不符")
	}
	c := &ctk1{
		Created: binary.BigEndian.Uint64(b[28:36]),
		Expires: binary.BigEndian.Uint64(b[36:44]),
	}
	copy(c.ExportID[:], b[12:28])
	copy(c.Key[:], b[68:100])
	if c.Key == ([ctk1KeySize]byte{}) {
		return nil, wrappedFormat("CTK1 Bridge Key 不得全零")
	}
	totalDeclared := binary.BigEndian.Uint64(b[52:60])
	var total uint64
	seen := make(map[string]byte, count)
	kinds := make(map[string]byte, count)
	off := 0
	for i := uint64(0); i < count; i++ {
		if len(manifest)-off < ctk1EntryPrefixSize {
			return nil, wrappedFormat("CTK1 清单条目被截断")
		}
		p := manifest[off : off+ctk1EntryPrefixSize]
		off += ctk1EntryPrefixSize
		kind := p[0]
		if kind != manifestKindFile && kind != manifestKindDir {
			return nil, wrappedFormat("CTK1 清单条目类型无效")
		}
		for _, x := range p[3:8] {
			if x != 0 {
				return nil, wrappedFormat("CTK1 条目保留字段非零")
			}
		}
		nameLen := int(binary.BigEndian.Uint16(p[1:3]))
		if nameLen == 0 || nameLen > len(manifest)-off {
			return nil, wrappedFormat("CTK1 清单条目名称长度无效")
		}
		rawName := string(manifest[off : off+nameLen])
		off += nameLen
		isDir := kind == manifestKindDir
		name, err := cantong.ValidateEntryName(rawName, isDir)
		if err != nil {
			return nil, wrappedFormat("CTK1 清单条目名称无效: %v", err)
		}
		if name != rawName {
			return nil, wrappedFormat("CTK1 清单条目名称不是规范形式")
		}
		en := manifestEntry{Kind: kind, Name: name, Size: binary.BigEndian.Uint64(p[8:16])}
		copy(en.SHA256[:], p[16:48])
		if isDir {
			if en.Size != 0 || en.SHA256 != ([32]byte{}) {
				return nil, wrappedFormat("CTK1 目录条目的大小/摘要必须为零")
			}
		} else {
			if en.Size > math.MaxInt64 {
				return nil, wrappedFormat("CTK1 文件条目大小超过平台上限")
			}
			if total > math.MaxUint64-en.Size {
				return nil, wrappedFormat("CTK1 文件总大小溢出")
			}
			total += en.Size
		}
		key := manifestCollisionKey(name)
		if _, exists := seen[key]; exists {
			return nil, wrappedFormat("CTK1 清单存在重复/折叠冲突名称")
		}
		seen[key] = kind
		kinds[key] = kind
		c.Entries = append(c.Entries, en)
	}
	if off != len(manifest) {
		return nil, wrappedFormat("CTK1 清单在条目之后还有尾随字节")
	}
	if totalDeclared != total {
		return nil, wrappedFormat("CTK1 total_file_bytes 与清单不一致")
	}
	for _, en := range c.Entries {
		parts := strings.Split(en.Name, "/")
		prefix := ""
		for i := 0; i < len(parts)-1; i++ {
			if i == 0 {
				prefix = parts[i]
			} else {
				prefix += "/" + parts[i]
			}
			if k, ok := kinds[manifestCollisionKey(prefix)]; ok && k != manifestKindDir {
				return nil, wrappedFormat("CTK1 清单把文件用作父目录")
			}
		}
	}
	return c, nil
}

func loadBridgeRecipients(vals []string) ([]*argoseal.RecipientPublic, error) {
	if len(vals) == 0 {
		return nil, usageErr("缺少 --to 接收者公钥；至少需要一个 --to")
	}
	if len(vals) > argoseal.A2MaxSlots {
		return nil, usageErr("--to 最多 %d 个接收者", argoseal.A2MaxSlots)
	}
	rs := make([]*argoseal.RecipientPublic, 0, len(vals))
	for _, path := range vals {
		if path == "-" || path == "" {
			return nil, usageErr("接收者公钥路径无效")
		}
		if err := cantong.CheckRegularSource(path, "接收者公钥文件"); err != nil {
			return nil, err
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, ioErr("无法打开接收者公钥文件")
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxRecipientJSONSize+1))
		_ = f.Close()
		if rerr != nil {
			return nil, ioErr("无法读取接收者公钥文件")
		}
		if len(data) > maxRecipientJSONSize {
			return nil, wrappedResource("接收者公钥文件超过 %d 字节上限", maxRecipientJSONSize)
		}
		r, perr := argoseal.ParseRecipientPublic(data)
		if perr != nil {
			return nil, usageErr("接收者公钥文件无效: %v", perr)
		}
		rs = append(rs, r)
	}
	return rs, nil
}

func cmdExportPortable(args []string, stdout, stderr io.Writer) (err error) {
	p, err := parseFlags(args, map[string]flagSpec{
		"input": {}, "output": {}, "to": {repeatable: true}, "vault": {},
		"passphrase-file": {}, "max-output": {},
	})
	if err != nil {
		return err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["export-portable"])
		return nil
	}
	input, err := oneInput(p, "输入目录或 .ctar 路径")
	if err != nil {
		return err
	}
	outZip, err := requireOutput(p)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.ToLower(outZip), ".zip") {
		return usageErr("-o 必须是以 .zip 结尾的 OUT.portable.zip 路径")
	}
	outKey := outZip[:len(outZip)-len(".zip")] + ".ctkey"
	maxOutput, err := parseMaxOutput(p)
	if err != nil {
		return err
	}
	recipients, err := loadBridgeRecipients(p.values["to"])
	if err != nil {
		return err
	}

	_, inputViaFlag := p.one("input")
	var sourceDir string
	var sourceCleanup string
	if inputViaFlag {
		if err := cantong.CheckRegularSource(input, ".ctar 输入"); err != nil {
			return err
		}
		format, serr := sniffFormat(input)
		if serr != nil {
			return serr
		}
		if format != fmtNative {
			return usageErr("-i 导出桥的输入必须是原生 .ctar（ARGSEAL3/CTP1），检测到 %s", format)
		}
		vault, ok := p.one("vault")
		if !ok {
			return usageErr("从 .ctar 导出便携桥必须提供 --vault VAULT")
		}
		passFile, passGiven := p.one("passphrase-file")
		zipAbsPre, err := cantong.DestinationAbsent(outZip)
		if err != nil {
			return err
		}
		if err := cantong.CheckOutputParent(zipAbsPre); err != nil {
			return err
		}
		srcStaging, err := privatefs.CreateTempDir(filepath.Dir(zipAbsPre), filepath.Base(zipAbsPre)+".ctzip-source-")
		if err != nil {
			return ioErr("无法在输出目录创建私有 .ctar 解包 staging: %v", err)
		}
		sourceCleanup = srcStaging
		defer func() {
			if sourceCleanup != "" {
				if rmErr := os.RemoveAll(sourceCleanup); rmErr != nil && err == nil {
					err = ioErr("清理 .ctar 解包 staging 失败")
				}
			}
		}()
		sourceDir = filepath.Join(srcStaging, "source")
		if err := cantong.UnpackFile(input, sourceDir, vault, passFile, passGiven, maxOutput, stderr); err != nil {
			return err
		}
	} else {
		if _, ok := p.one("vault"); ok {
			return usageErr("目录输入不需要 --vault；仅在 -i IN.ctar 时使用 Vault")
		}
		if _, ok := p.one("passphrase-file"); ok {
			return usageErr("目录输入不接受 --passphrase-file；仅在 -i IN.ctar 时使用")
		}
		srcReal, srcInfo, err := cantong.PrecheckPackSource(input)
		if err != nil {
			return err
		}
		outZipAbs0, err := cantong.DestinationAbsent(outZip)
		if err != nil {
			return err
		}
		if err := cantong.CheckPackOutputOutsideSource(srcReal, srcInfo, outZipAbs0); err != nil {
			return err
		}
		sourceDir = srcReal
	}
	outZipAbs, err := cantong.DestinationAbsent(outZip)
	if err != nil {
		return err
	}
	if err := cantong.CheckOutputParent(outZipAbs); err != nil {
		return err
	}
	outKeyAbs, err := cantong.DestinationAbsent(outKey)
	if err != nil {
		return err
	}
	if filepath.Dir(outKeyAbs) != filepath.Dir(outZipAbs) {
		return usageErr("输出 zip 与 ctkey 必须位于同一父目录")
	}
	// A directory input may change between the precheck above and this point;
	// compare the final absolute targets once more using the same shared rule.
	if !inputViaFlag {
		srcReal, srcInfo, err := cantong.PrecheckPackSource(input)
		if err != nil {
			return err
		}
		if err := cantong.CheckPackOutputOutsideSource(srcReal, srcInfo, outZipAbs); err != nil {
			return err
		}
		if err := cantong.CheckPackOutputOutsideSource(srcReal, srcInfo, outKeyAbs); err != nil {
			return err
		}
	}

	parent := filepath.Dir(outZipAbs)
	zipFile, zipTmp, err := privatefs.CreateTempFile(parent, filepath.Base(outZipAbs)+".ctzip-partial-")
	if err != nil {
		return ioErr("无法创建 ZIP 私有 staging 文件: %v", err)
	}
	keyFile, keyTmp, err := privatefs.CreateTempFile(parent, filepath.Base(outKeyAbs)+".ctzip-partial-")
	if err != nil {
		_ = zipFile.Close()
		_ = os.Remove(zipTmp)
		return ioErr("无法创建 .ctkey 私有 staging 文件: %v", err)
	}
	zipCommitted, keyCommitted := false, false
	defer func() {
		if zipFile != nil {
			_ = zipFile.Close()
		}
		if keyFile != nil {
			_ = keyFile.Close()
		}
		if zipTmp != "" {
			_ = os.Remove(zipTmp)
		}
		if keyTmp != "" {
			_ = os.Remove(keyTmp)
		}
	}()

	var key [ctk1KeySize]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return ioErr("无法生成 CSPRNG Bridge Key")
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	keyHex := hex.EncodeToString(key[:])
	entries, total, werr := writePortableZIP(zipFile, sourceDir, keyHex, maxOutput)
	if werr != nil {
		return werr
	}
	if err := zipFile.Sync(); err != nil {
		return ioErr("同步 ZIP staging 文件失败: %v", err)
	}
	if err := zipFile.Close(); err != nil {
		zipFile = nil
		return ioErr("关闭 ZIP staging 文件失败: %v", err)
	}
	zipFile = nil

	// In-process validation before creating the capsule: every regular member
	// must authenticate as AES-256 AE-2 and match the manifest we are about to
	// seal. This intentionally uses the same verifier as key-unlock --portable.
	zipAbsTmp, err := filepath.Abs(zipTmp)
	if err != nil {
		return ioErr("无法解析 ZIP staging 路径")
	}
	var exportID [ctk1ExportIDSize]byte
	if _, err := io.ReadFull(rand.Reader, exportID[:]); err != nil {
		return ioErr("无法生成 CTK1 export_id")
	}
	capInfo := &ctk1{ExportID: exportID, Created: uint64(time.Now().Unix()), Expires: 0, Key: key, Entries: entries}
	if err := verifyPortableZIP(zipAbsTmp, keyHex, capInfo); err != nil {
		return fmt.Errorf("%w: 导出后自检失败: %v", argoseal.ErrFormat, err)
	}
	payload, err := encodeCTK1(capInfo)
	if err != nil {
		return err
	}
	if len(payload) > maxPortableCapsulePayload {
		return wrappedResource("CTK1 胶囊超过长度上限")
	}
	if _, err := argoseal.A2Seal(keyFile, bytes.NewReader(payload), recipients, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw}); err != nil {
		return err
	}
	for i := range payload {
		payload[i] = 0 // contains the Bridge Key
	}
	zeroCapsuleKey(capInfo)
	if err := keyFile.Sync(); err != nil {
		return ioErr("同步 .ctkey staging 文件失败: %v", err)
	}
	if err := keyFile.Close(); err != nil {
		keyFile = nil
		return ioErr("关闭 .ctkey staging 文件失败: %v", err)
	}
	keyFile = nil

	// Commit both outputs; if the second no-replace rename fails, roll back the
	// first so callers never observe a half pair. This is not a crash/power-loss
	// transaction.
	if err := argoseal.RenameNoReplace(zipTmp, outZipAbs); err != nil {
		return err
	}
	zipCommitted = true
	if err := argoseal.RenameNoReplace(keyTmp, outKeyAbs); err != nil {
		rbErr := os.Remove(outZipAbs)
		if rbErr == nil {
			zipCommitted = false
			zipTmp = ""
		}
		if rbErr != nil {
			return errors.Join(err, ioErr("回滚已提交的 ZIP 失败: %v", rbErr))
		}
		return err
	}
	keyCommitted = true
	zipTmp, keyTmp = "", ""
	_ = zipCommitted
	_ = keyCommitted
	_ = total
	return nil
}

func zeroCapsuleKey(c *ctk1) {
	for i := range c.Key {
		c.Key[i] = 0
	}
}

// writePortableZIP converts the audited deterministic tar stream of srcDir to
// a proper WinZip AES-256 AE-2 ZIP. Every regular file (including empty files)
// uses Deflate + AES-256 with a fresh per-file salt; directories are plain
// Store entries. No ZipCrypto or plaintext-file fallback exists.
func writePortableZIP(dst *os.File, srcDir, keyHex string, maxOutput uint64) (entries []manifestEntry, total uint64, err error) {
	pr, pw := io.Pipe()
	prodDone := make(chan error, 1)
	go func() {
		perr := cantong.WriteTar(pw, srcDir)
		if perr != nil {
			_ = pw.CloseWithError(perr)
		} else {
			_ = pw.Close()
		}
		prodDone <- perr
	}()
	defer func() {
		if err != nil {
			_ = pr.CloseWithError(err)
		}
		if prodErr := <-prodDone; err == nil && prodErr != nil {
			err = prodErr
			entries = nil
			total = 0
		}
	}()
	zw := yeka.NewWriter(dst)
	tr := tar.NewReader(pr)
	fixedModTime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for {
		th, rerr := tr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, 0, rerr
		}
		isDir := th.Typeflag == tar.TypeDir
		isFile := th.Typeflag == tar.TypeReg || th.Typeflag == tar.TypeRegA
		if !isDir && !isFile {
			return nil, 0, wrappedPolicy("便携导出只接受普通文件和目录（tar 类型 %q）", th.Typeflag)
		}
		if th.Linkname != "" {
			return nil, 0, wrappedPolicy("便携导出来源带链接目标，拒绝")
		}
		if isDir && th.Size != 0 {
			return nil, 0, wrappedFormat("便携导出的目录条目大小非零")
		}
		name, verr := cantong.ValidateEntryName(th.Name, isDir)
		if verr != nil {
			return nil, 0, verr
		}
		zipName := name
		if isDir {
			zipName += "/"
		}
		fh := &yeka.FileHeader{
			Name:           zipName,
			Method:         yeka.Deflate,
			Flags:          0x800, // UTF-8 names; yeka adds the data-descriptor bit
			CreatorVersion: (3 << 8) | 20,
			ModifiedTime:   0,
			ModifiedDate:   0,
		}
		fh.SetModTime(fixedModTime)
		entry := manifestEntry{Kind: manifestKindFile, Name: name}
		if isDir {
			entry.Kind = manifestKindDir
			fh.Method = yeka.Store
			fh.SetMode(os.ModeDir | 0755)
			if _, werr := zw.CreateHeader(fh); werr != nil {
				return nil, 0, ioErr("写入便携 ZIP 目录条目失败: %v", werr)
			}
			entries = append(entries, entry)
			continue
		}
		if th.Size < 0 {
			return nil, 0, wrappedFormat("便携导出的文件条目大小为负")
		}
		if total > maxOutput || uint64(th.Size) > maxOutput-total {
			return nil, 0, wrappedResource("便携导出的文件内容总量超过 --max-output %d 字节", maxOutput)
		}
		mode := os.FileMode(0644)
		if th.Mode&0111 != 0 {
			mode = 0755
		}
		fh.SetMode(mode)
		fh.SetPassword(keyHex)
		fh.SetEncryptionMethod(yeka.AES256Encryption)
		w, werr := zw.CreateHeader(fh)
		if werr != nil {
			return nil, 0, ioErr("写入便携 ZIP 文件头失败: %v", werr)
		}
		h := sha256.New()
		n, cerr := io.Copy(io.MultiWriter(w, h), tr)
		if cerr != nil {
			return nil, 0, ioErr("写入便携 ZIP 文件内容失败: %v", cerr)
		}
		if n != th.Size {
			return nil, 0, wrappedFormat("便携导出时来源文件大小发生变化")
		}
		copy(entry.SHA256[:], h.Sum(nil))
		entry.Size = uint64(n)
		total += uint64(n)
		entries = append(entries, entry)
	}
	if werr := zw.Close(); werr != nil {
		return nil, 0, ioErr("关闭便携 ZIP writer 失败: %v", werr)
	}
	return entries, total, nil
}

// verifyPortableZIP is the read-only Bridge consistency check. It never
// extracts to disk and never executes archive content. It is deliberately
// stricter than generic extractZIP: every regular member must be WinZip
// AES-256 AE-2, every directory plain Store, and the member order/name/kind,
// size and SHA-256 must exactly match the A2-S-authenticated CTK1 manifest.
func verifyPortableZIP(zipPath, password string, c *ctk1) error {
	if err := validatePortableZIPLayout(zipPath); err != nil {
		return err
	}
	zr, err := yeka.OpenReader(zipPath)
	if err != nil {
		return zipReadError("便携 ZIP", err, true)
	}
	defer zr.Close()
	if len(zr.File) != len(c.Entries) {
		return fmt.Errorf("%w: 便携 ZIP 成员数 %d 与 CTK1 清单 %d 不符", argoseal.ErrArchiveCollision, len(zr.File), len(c.Entries))
	}
	for i, f := range zr.File {
		exp := c.Entries[i]
		name, nerr := zipEntryDisplayName(f.Name, f.Extra)
		if nerr != nil {
			return nerr
		}
		isDir := zipEntryIsDir(name, f)
		rawName := name
		if isDir {
			rawName = strings.TrimSuffix(name, "/")
		}
		canonical, verr := cantong.ValidateEntryName(rawName, isDir)
		if verr != nil {
			return verr
		}
		expIsDir := exp.Kind == manifestKindDir
		if isDir != expIsDir || canonical != exp.Name {
			return fmt.Errorf("%w: 便携 ZIP 第 %d 个成员名称/类型与 CTK1 清单不符", argoseal.ErrArchiveCollision, i)
		}
		aes, aerr := parseZipAESExtra(f.Extra)
		if aerr != nil {
			return aerr
		}
		if isDir {
			if f.IsEncrypted() || aes.present || f.Method != yeka.Store || f.UncompressedSize64 != 0 {
				return wrappedUnsupported("当前便携 profile 要求目录为未加密 Store 条目（成员 %s）", name)
			}
			continue
		}
		if !f.IsEncrypted() || !aes.present || aes.version != 2 || aes.vendor != 0x4541 ||
			aes.strength != 3 || !validZipMethod(aes.method) || f.Method != aes.method {
			return wrappedUnsupported("便携 ZIP 成员 %s 不是 WinZip AES-256 AE-2（禁止 ZipCrypto/明文回退）", name)
		}
		if f.ReaderVersion < 51 {
			return wrappedUnsupported("便携 ZIP 成员 %s 的 version-needed-to-extract 低于 5.1", name)
		}
		if f.UncompressedSize64 != exp.Size {
			return fmt.Errorf("%w: 便携 ZIP 成员 %s 声明大小与 CTK1 清单不符", argoseal.ErrArchiveCollision, name)
		}
		f.SetPassword(password)
		if f.DeferAuth {
			return wrappedUnsupported("便携 ZIP AES 延迟认证被拒绝")
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return zipReadError(name, oerr, true)
		}
		h := sha256.New()
		n, cerr := io.Copy(h, io.LimitReader(rc, int64(exp.Size)+1))
		_ = rc.Close()
		if cerr != nil {
			return zipReadError(name, cerr, true)
		}
		if uint64(n) != exp.Size {
			return fmt.Errorf("%w: 便携 ZIP 成员 %s 实际大小与 CTK1 清单不符", argoseal.ErrArchiveCollision, name)
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != exp.SHA256 {
			return fmt.Errorf("%w: 便携 ZIP 成员 %s 的 SHA-256 与 CTK1 清单不符", argoseal.ErrArchiveCollision, name)
		}
	}
	return nil
}

func cmdKeyUnlock(args []string, stdout, stderr io.Writer) error {
	p, err := parseFlags(args, map[string]flagSpec{
		"input": {}, "portable": {}, "vault": {}, "passphrase-file": {},
		"reveal": {boolean: true}, "verify-only": {boolean: true},
	})
	if err != nil {
		return err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["key-unlock"])
		return nil
	}
	reveal, verifyOnly := p.bools["reveal"], p.bools["verify-only"]
	if reveal && verifyOnly {
		return usageErr("--reveal 与 --verify-only 不能同时使用")
	}
	input, ok := p.one("input")
	if !ok {
		return usageErr("缺少 -i CTKEY 输入路径")
	}
	if input == "-" || input == "" {
		return usageErr("CTKEY 输入路径无效或使用了不支持的 -")
	}
	vaultPath, ok := p.one("vault")
	if !ok {
		return usageErr("缺少 --vault VAULT")
	}
	portablePath, hasPortable := p.one("portable")
	if hasPortable && (portablePath == "-" || portablePath == "") {
		return usageErr("--portable 路径无效")
	}
	if err := cantong.CheckRegularSource(input, "CTK1 胶囊"); err != nil {
		return err
	}
	if hasPortable {
		if err := cantong.CheckRegularSource(portablePath, "便携 ZIP"); err != nil {
			return err
		}
	}
	f, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开 CTK1 胶囊")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ioErr("无法读取 CTK1 胶囊信息")
	}
	// Ciphertext adds A2 headers/records/tags; bound trivially huge inputs
	// before the A2 reader starts walking them.
	if fi.Size() > int64(maxPortableCapsulePayload)+(8<<20) {
		return wrappedResource("CTK1 胶囊密文超过长度上限")
	}
	hdr, err := argoseal.A2Inspect(f, nil)
	if err != nil {
		return err
	}
	if hdr.Version != argoseal.A2Version || hdr.Suite != argoseal.A2SuiteStable || hdr.TransformID != 0 || hdr.PayloadKind != argoseal.KindOpaque {
		return wrappedUnsupported("key-unlock 只接受 A2-S suite=4 的 opaque 胶囊（实际 suite=%d kind=%d transform=%d）", hdr.Suite, hdr.PayloadKind, hdr.TransformID)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ioErr("无法重新定位 CTK1 胶囊")
	}
	passFile, passGiven := p.one("passphrase-file")
	vault, err := cantong.OpenVaultFile(vaultPath, passFile, passGiven, stderr)
	if err != nil {
		return err
	}
	defer vault.Close()
	var payload bytes.Buffer
	if _, err := argoseal.A2Open(&payload, f, vault, &argoseal.A2OpenOptions{MaxOutputBytes: maxPortableCapsulePayload + 1}); err != nil {
		return err
	}
	c, err := parseCTK1(payload.Bytes())
	for i := range payload.Bytes() {
		payload.Bytes()[i] = 0
	}
	if err != nil {
		return err
	}
	defer zeroCapsuleKey(c)
	if hasPortable {
		if err := verifyPortableZIP(portablePath, hex.EncodeToString(c.Key[:]), c); err != nil {
			return err
		}
	}
	if reveal {
		// The only designed path that writes the Bridge Key in clear.
		fmt.Fprintf(stdout, "%x\n", c.Key[:])
		return nil
	}
	files, dirs := 0, 0
	var total uint64
	for _, e := range c.Entries {
		if e.Kind == manifestKindDir {
			dirs++
		} else {
			files++
			total += e.Size
		}
	}
	if verifyOnly {
		if hasPortable {
			fmt.Fprintf(stdout, "CTK1 OK: A2-S authenticated; portable ZIP local/central/EOCD layout valid and encrypted members match manifest (%d entries: %d files, %d dirs, %d file bytes)\n", len(c.Entries), files, dirs, total)
		} else {
			fmt.Fprintf(stdout, "CTK1 OK: A2-S authenticated; manifest structurally valid (%d entries: %d files, %d dirs)\n", len(c.Entries), files, dirs)
		}
		return nil
	}
	fmt.Fprintf(stdout, "CTK1 capsule: authenticated\n")
	fmt.Fprintf(stdout, "container=portable-zip (WinZip AES-256 AE-2)\n")
	fmt.Fprintf(stdout, "export_id=%x\n", c.ExportID[:])
	fmt.Fprintf(stdout, "created_unix=%d\nexpires_unix=%d\n", c.Created, c.Expires)
	fmt.Fprintf(stdout, "entries=%d files=%d dirs=%d file_bytes=%d\n", len(c.Entries), files, dirs, total)
	portableStatus := "not supplied; not verified"
	if hasPortable {
		portableStatus = "layout + manifest verified"
	}
	fmt.Fprintf(stdout, "portable_zip=%s\n", portableStatus)
	fmt.Fprintln(stdout, "bridge_key=HIDDEN (use --reveal explicitly; no sender authentication; expiry/time metadata are hints only)")
	return nil
}
