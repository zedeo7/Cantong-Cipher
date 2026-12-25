package main

import (
	stdzip "archive/zip"
	"encoding/binary"
	"io"
	"math"
	"os"
)

const (
	zipLocalHeaderSignature    = 0x04034b50
	zipCentralHeaderSignature  = 0x02014b50
	zipEOCDSignature           = 0x06054b50
	zip64EOCDSignature         = 0x06064b50
	zip64EOCDLocatorSignature  = 0x07064b50
	zipDataDescriptorSignature = 0x08074b50
	zipLocalHeaderLength       = 30
	zipCentralHeaderLength     = 46
	zipEOCDLength              = 22
	zip64EOCDMinLength         = 56
	zip64EOCDLocatorLength     = 20
	zipDataDescriptor32Length  = 16
	zipDataDescriptor64Length  = 24
	zipLocalDataDescriptorFlag = 0x0008
)

// maxEncryptedZIPMemberCompressedBytes is the fixed, per-member cap on the
// compressed size declared by a ZIP central-directory entry. It is enforced
// before CTZIP hands an archive to yeka/zip, whose default DeferAuth=false
// buffered authentication copies the whole member's compressed ciphertext
// into memory before checking the HMAC. CTZIP never enables DeferAuth. The cap
// is independent of --max-output (which limits decoded content), and it is
// not a cap on the total compressed size of an archive or on process memory.
const maxEncryptedZIPMemberCompressedBytes uint64 = 256 << 20

// checkZIPEntryCompressedSize rejects an over-limit declared compressed size
// before yeka/zip opens (and therefore before it buffers) the member.
func checkZIPEntryCompressedSize(name string, compressed uint64) error {
	if compressed > maxEncryptedZIPMemberCompressedBytes {
		return wrappedResource("ZIP 条目 %s 声明压缩大小 %d 字节，超过固定上限 %d 字节（认证前密文缓冲上限）", name, compressed, maxEncryptedZIPMemberCompressedBytes)
	}
	return nil
}

func zipReadAt(f *os.File, off int64, p []byte) error {
	if off < 0 {
		return io.ErrUnexpectedEOF
	}
	n, err := f.ReadAt(p, off)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// validatePortableZIPLayout checks the byte-level ZIP structure that yeka/zip
// and archive/zip do not cross-check during normal reads. It is used only by
// key-unlock --portable (and the export self-check) for the exact bridge layout
// written by writePortableZIP:
//
//   - every local-header name/flags/method/AES-extra matches its central entry;
//   - local CRC/sizes are zero with the data-descriptor flag, and each
//     data-descriptor CRC/compressed/uncompressed size matches the central one;
//   - the central directory immediately follows all local records, every
//     central name agrees with the standard library's parsed central entry;
//   - EOCD (including the ZIP64 EOCD/locator when present) is structurally
//     consistent and ends at the exact end of file (no trailing bytes).
//
// It does not decrypt data; verifyPortableZIP performs password/HMAC/SHA-256
// checks separately. A layout mismatch here is a format/profile failure
// (exit 4); a declared compressed size over the fixed per-member cap is a
// resource-limit failure (exit 7).
func validatePortableZIPLayout(zipPath string) error {
	cr, err := stdzip.OpenReader(zipPath)
	if err != nil {
		return zipReadError("便携 ZIP", err, true)
	}
	defer cr.Close()
	f, err := os.Open(zipPath)
	if err != nil {
		return ioErr("无法打开便携 ZIP 进行布局校验")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ioErr("无法读取便携 ZIP 信息")
	}
	size := fi.Size()
	if size < zipEOCDLength {
		return wrappedFormat("便携 ZIP 过短，缺少中央目录结尾")
	}

	// verifyPortableZIP calls this function before it opens the archive with
	// yeka/zip. Enforce the declared compressed-size cap here, while only the
	// standard library's central-directory view is in hand, so an over-limit
	// member can never reach yeka's buffered authentication reader.
	for _, cf := range cr.File {
		if err := checkZIPEntryCompressedSize(cf.Name, cf.CompressedSize64); err != nil {
			return err
		}
	}

	var pos int64
	for i, cf := range cr.File {
		if pos < 0 || size-pos < zipLocalHeaderLength {
			return wrappedFormat("便携 ZIP 本地头 #%d 被截断", i)
		}
		var lh [zipLocalHeaderLength]byte
		if err := zipReadAt(f, pos, lh[:]); err != nil {
			return wrappedFormat("便携 ZIP 本地头 #%d 读取失败", i)
		}
		if binary.LittleEndian.Uint32(lh[0:4]) != zipLocalHeaderSignature {
			return wrappedFormat("便携 ZIP 本地头 #%d 签名/顺序无效（本地记录与中央目录不一致）", i)
		}
		flags := binary.LittleEndian.Uint16(lh[6:8])
		method := binary.LittleEndian.Uint16(lh[8:10])
		localCRC := binary.LittleEndian.Uint32(lh[14:18])
		localCSize := binary.LittleEndian.Uint32(lh[18:22])
		localUSize := binary.LittleEndian.Uint32(lh[22:26])
		nameLen := int(binary.LittleEndian.Uint16(lh[26:28]))
		extraLen := int(binary.LittleEndian.Uint16(lh[28:30]))
		recordEnd := pos + zipLocalHeaderLength + int64(nameLen) + int64(extraLen)
		if recordEnd < pos || recordEnd > size {
			return wrappedFormat("便携 ZIP 本地头 #%d 的名称/extra 长度越界", i)
		}
		name := make([]byte, nameLen)
		if err := zipReadAt(f, pos+zipLocalHeaderLength, name); err != nil {
			return wrappedFormat("便携 ZIP 本地头 #%d 名称读取失败", i)
		}
		extra := make([]byte, extraLen)
		if err := zipReadAt(f, pos+zipLocalHeaderLength+int64(nameLen), extra); err != nil {
			return wrappedFormat("便携 ZIP 本地头 #%d extra 读取失败", i)
		}
		if string(name) != cf.Name {
			return wrappedFormat("便携 ZIP 本地头 #%d 名称与中央目录不一致", i)
		}
		if flags != cf.Flags || method != cf.Method {
			return wrappedFormat("便携 ZIP 本地头 #%d flags/method 与中央目录不一致", i)
		}
		centralAES, aerr := parseZipAESExtra(cf.Extra)
		if aerr != nil {
			return aerr
		}
		localAES, lerr := parseZipAESExtra(extra)
		if lerr != nil {
			return lerr
		}
		if localAES != centralAES {
			return wrappedFormat("便携 ZIP 本地头 #%d AES extra 与中央目录不一致", i)
		}
		if flags&zipLocalDataDescriptorFlag != 0 {
			// writePortableZIP always uses a data descriptor and writes zero in
			// the three local size/CRC fields.
			if localCRC != 0 || localCSize != 0 || localUSize != 0 {
				return wrappedFormat("便携 ZIP 本地头 #%d 在 data descriptor 模式下 CRC/大小不是零", i)
			}
		} else {
			return wrappedFormat("便携 ZIP 本地头 #%d 缺少 bridge profile 的 data descriptor 标志", i)
		}
		if cf.CompressedSize64 > uint64(size-recordEnd) {
			return wrappedFormat("便携 ZIP 成员 #%d 压缩数据长度越界", i)
		}
		dataEnd := recordEnd + int64(cf.CompressedSize64)
		isZip64Sizes := cf.CompressedSize64 > math.MaxUint32 || cf.UncompressedSize64 > math.MaxUint32
		descLen := int64(zipDataDescriptor32Length)
		if isZip64Sizes {
			descLen = zipDataDescriptor64Length
		}
		if size-dataEnd < descLen {
			return wrappedFormat("便携 ZIP 成员 #%d data descriptor 被截断", i)
		}
		dd := make([]byte, descLen)
		if err := zipReadAt(f, dataEnd, dd); err != nil {
			return wrappedFormat("便携 ZIP 成员 #%d data descriptor 读取失败", i)
		}
		if binary.LittleEndian.Uint32(dd[0:4]) != zipDataDescriptorSignature {
			return wrappedFormat("便携 ZIP 成员 #%d data descriptor 签名无效", i)
		}
		if binary.LittleEndian.Uint32(dd[4:8]) != cf.CRC32 {
			return wrappedFormat("便携 ZIP 成员 #%d data descriptor CRC 与中央目录不一致", i)
		}
		var cc, uu uint64
		if isZip64Sizes {
			cc = binary.LittleEndian.Uint64(dd[8:16])
			uu = binary.LittleEndian.Uint64(dd[16:24])
		} else {
			cc = uint64(binary.LittleEndian.Uint32(dd[8:12]))
			uu = uint64(binary.LittleEndian.Uint32(dd[12:16]))
		}
		if cc != cf.CompressedSize64 || uu != cf.UncompressedSize64 {
			return wrappedFormat("便携 ZIP 成员 #%d data descriptor 大小与中央目录不一致", i)
		}
		pos = dataEnd + descLen
	}

	cdStart := pos
	for i, cf := range cr.File {
		if size-pos < zipCentralHeaderLength {
			return wrappedFormat("便携 ZIP 中央目录条目 #%d 被截断", i)
		}
		var ch [zipCentralHeaderLength]byte
		if err := zipReadAt(f, pos, ch[:]); err != nil {
			return wrappedFormat("便携 ZIP 中央目录条目 #%d 读取失败", i)
		}
		if binary.LittleEndian.Uint32(ch[0:4]) != zipCentralHeaderSignature {
			return wrappedFormat("便携 ZIP 中央目录条目 #%d 签名/起始偏移无效", i)
		}
		nameLen := int(binary.LittleEndian.Uint16(ch[28:30]))
		extraLen := int(binary.LittleEndian.Uint16(ch[30:32]))
		commentLen := int(binary.LittleEndian.Uint16(ch[32:34]))
		recordLen := int64(zipCentralHeaderLength + nameLen + extraLen + commentLen)
		if recordLen < zipCentralHeaderLength || size-pos < recordLen {
			return wrappedFormat("便携 ZIP 中央目录条目 #%d 长度越界", i)
		}
		if nameLen > 0 {
			name := make([]byte, nameLen)
			if err := zipReadAt(f, pos+zipCentralHeaderLength, name); err != nil {
				return wrappedFormat("便携 ZIP 中央目录条目 #%d 名称读取失败", i)
			}
			if string(name) != cf.Name {
				return wrappedFormat("便携 ZIP 中央目录条目 #%d 名称与标准库解析不一致", i)
			}
		}
		pos += recordLen
	}
	cdEnd := pos
	cdSize := cdEnd - cdStart
	if cdSize < 0 || size-cdEnd < 4 {
		return wrappedFormat("便携 ZIP 中央目录后缺少结尾记录或被截断")
	}
	var sigBuf [4]byte
	if err := zipReadAt(f, cdEnd, sigBuf[:]); err != nil {
		return wrappedFormat("便携 ZIP 结尾记录签名读取失败")
	}
	sig := binary.LittleEndian.Uint32(sigBuf[:])
	eocdPos := cdEnd
	hasZip64 := false
	var z64Entries, z64CDSize, z64CDOffset uint64
	switch sig {
	case zipEOCDSignature:
		// Regular EOCD follows the central directory directly.
	case zip64EOCDSignature:
		hasZip64 = true
		if size-cdEnd < zip64EOCDMinLength {
			return wrappedFormat("便携 ZIP ZIP64 EOCD 被截断")
		}
		var zh [zip64EOCDMinLength]byte
		if err := zipReadAt(f, cdEnd, zh[:]); err != nil {
			return wrappedFormat("便携 ZIP ZIP64 EOCD 读取失败")
		}
		recordSize := binary.LittleEndian.Uint64(zh[4:12])
		if recordSize < 44 || recordSize > uint64(size-cdEnd-12) {
			return wrappedFormat("便携 ZIP ZIP64 EOCD 长度字段无效")
		}
		zip64End := cdEnd + 12 + int64(recordSize)
		if zip64End < cdEnd || size-zip64End < zip64EOCDLocatorLength {
			return wrappedFormat("便携 ZIP ZIP64 locator 被截断")
		}
		var loc [zip64EOCDLocatorLength]byte
		if err := zipReadAt(f, zip64End, loc[:]); err != nil {
			return wrappedFormat("便携 ZIP ZIP64 locator 读取失败")
		}
		if binary.LittleEndian.Uint32(loc[0:4]) != zip64EOCDLocatorSignature ||
			binary.LittleEndian.Uint32(loc[4:8]) != 0 || binary.LittleEndian.Uint32(loc[16:20]) != 1 {
			return wrappedFormat("便携 ZIP ZIP64 locator 签名/磁盘字段无效")
		}
		if binary.LittleEndian.Uint64(loc[8:16]) != uint64(cdEnd) {
			return wrappedFormat("便携 ZIP ZIP64 locator 偏移与 ZIP64 EOCD 不一致")
		}
		z64Entries = binary.LittleEndian.Uint64(zh[32:40])
		z64CDSize = binary.LittleEndian.Uint64(zh[40:48])
		z64CDOffset = binary.LittleEndian.Uint64(zh[48:56])
		eocdPos = zip64End + zip64EOCDLocatorLength
	default:
		return wrappedFormat("便携 ZIP 中央目录后签名无效（尾随/拼接或非标准布局）")
	}
	if size-eocdPos < zipEOCDLength {
		return wrappedFormat("便携 ZIP EOCD 被截断")
	}
	var eh [zipEOCDLength]byte
	if err := zipReadAt(f, eocdPos, eh[:]); err != nil {
		return wrappedFormat("便携 ZIP EOCD 读取失败")
	}
	if binary.LittleEndian.Uint32(eh[0:4]) != zipEOCDSignature {
		return wrappedFormat("便携 ZIP 缺少 EOCD 签名")
	}
	commentLen := int64(binary.LittleEndian.Uint16(eh[20:22]))
	if eocdPos+zipEOCDLength+commentLen != size {
		return wrappedFormat("便携 ZIP EOCD 后存在尾随数据，或注释长度与文件结尾不符")
	}
	eEntries := uint64(binary.LittleEndian.Uint16(eh[10:12]))
	eCDSize := uint64(binary.LittleEndian.Uint32(eh[12:16]))
	eCDOffset := uint64(binary.LittleEndian.Uint32(eh[16:20]))
	if hasZip64 {
		if eEntries != 0xffff || eCDSize != 0xffffffff || eCDOffset != 0xffffffff {
			return wrappedFormat("便携 ZIP 带 ZIP64 EOCD 但普通 EOCD 不是 ZIP64 哨兵值")
		}
		if z64Entries != uint64(len(cr.File)) || z64CDSize != uint64(cdSize) || z64CDOffset != uint64(cdStart) {
			return wrappedFormat("便携 ZIP ZIP64 EOCD 条目数/中央目录大小/偏移与实际布局不一致")
		}
	} else {
		if eEntries == 0xffff || eCDSize == 0xffffffff || eCDOffset == 0xffffffff {
			return wrappedFormat("便携 ZIP 普通 EOCD 使用 ZIP64 哨兵但缺少 ZIP64 EOCD")
		}
		if eEntries != uint64(len(cr.File)) || eCDSize != uint64(cdSize) || eCDOffset != uint64(cdStart) {
			return wrappedFormat("便携 ZIP EOCD 条目数/中央目录大小/偏移与实际布局不一致")
		}
	}
	return nil
}
