package argoseal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"filippo.io/mlkem768/xwing"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	vaultHeaderSize             = 68
	vaultMinFileSize            = vaultHeaderSize + 16
	vaultMaxFileSize            = 1 << 20
	vaultMaxPlaintext           = 64 << 10
	vaultVersion         uint16 = 1
	vaultKDFID           uint16 = 1
	maxRecipientJSONSize        = 16 << 10
)

var vaultKeyLabel = []byte("ARGVAULT/key/v1\x00")

// RecipientPublic is a public X-Wing recipient binding.
type RecipientPublic struct {
	PublicKey []byte
	Hint      [16]byte
}

type recipientJSON struct {
	Schema    string `json:"schema"`
	PublicKey string `json:"public_key"`
	Hint      string `json:"hint"`
}

const recipientSchema = "argoseal-recipient-v1"

func recipientFromEncapsulationKey(pk []byte) (*RecipientPublic, error) {
	if len(pk) != xwing.EncapsulationKeySize {
		return nil, fmt.Errorf("%w: recipient public key must be %d bytes", ErrInvalidArgument, xwing.EncapsulationKeySize)
	}
	r := &RecipientPublic{PublicKey: append([]byte(nil), pk...)}
	r.Hint = a2RecipientHint(r.PublicKey)
	return r, nil
}

func validateRecipient(r *RecipientPublic) error {
	if r == nil {
		return fmt.Errorf("%w: nil recipient", ErrInvalidArgument)
	}
	if len(r.PublicKey) != xwing.EncapsulationKeySize {
		return fmt.Errorf("%w: recipient public key must be %d bytes", ErrInvalidArgument, xwing.EncapsulationKeySize)
	}
	want := a2RecipientHint(r.PublicKey)
	if want != r.Hint {
		return fmt.Errorf("%w: recipient hint does not match public key", ErrInvalidArgument)
	}
	return nil
}

// Marshal returns the canonical public recipient JSON bundle.
func (r *RecipientPublic) Marshal() ([]byte, error) {
	if err := validateRecipient(r); err != nil {
		return nil, err
	}
	out, err := json.Marshal(recipientJSON{
		Schema:    recipientSchema,
		PublicKey: base64.StdEncoding.EncodeToString(r.PublicKey),
		Hint:      hex.EncodeToString(r.Hint[:]),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: could not marshal recipient", ErrInvalidArgument)
	}
	if len(out) > maxRecipientJSONSize {
		return nil, fmt.Errorf("%w: recipient JSON exceeds %d bytes", ErrResourceLimit, maxRecipientJSONSize)
	}
	return out, nil
}

// ParseRecipientPublic strictly parses a public recipient JSON bundle.
func ParseRecipientPublic(data []byte) (*RecipientPublic, error) {
	if len(data) > maxRecipientJSONSize {
		return nil, fmt.Errorf("%w: recipient JSON exceeds %d bytes", ErrResourceLimit, maxRecipientJSONSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var in recipientJSON
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("%w: invalid recipient JSON", ErrInvalidArgument)
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing recipient JSON data", ErrInvalidArgument)
	}
	if in.Schema != recipientSchema {
		return nil, fmt.Errorf("%w: unsupported recipient schema", ErrInvalidArgument)
	}
	pk, err := base64.StdEncoding.Strict().DecodeString(in.PublicKey)
	if err != nil || base64.StdEncoding.EncodeToString(pk) != in.PublicKey {
		return nil, fmt.Errorf("%w: invalid recipient public_key base64", ErrInvalidArgument)
	}
	if len(pk) != xwing.EncapsulationKeySize {
		return nil, fmt.Errorf("%w: recipient public key must be %d bytes", ErrInvalidArgument, xwing.EncapsulationKeySize)
	}
	hintBytes, err := hex.DecodeString(in.Hint)
	if err != nil || len(hintBytes) != 16 || len(in.Hint) != 32 {
		return nil, fmt.Errorf("%w: invalid recipient hint", ErrInvalidArgument)
	}
	var hint [16]byte
	copy(hint[:], hintBytes)
	want := a2RecipientHint(pk)
	if hint != want {
		return nil, fmt.Errorf("%w: recipient hint does not match public key", ErrInvalidArgument)
	}
	return &RecipientPublic{PublicKey: pk, Hint: hint}, nil
}

func vaultParamsProblem(p Params) string {
	if p.Threads < 1 || uint32(p.Threads) > hardMaxThreads {
		return "threads out of range (1..16)"
	}
	if p.Time < 1 || p.Time > hardMaxTime {
		return "time out of range (1..64)"
	}
	lower := uint64(64)
	if v := 8 * uint64(p.Threads); v > lower {
		lower = v
	}
	if uint64(p.MemoryKiB) < lower || p.MemoryKiB > hardMaxMemoryKiB {
		return fmt.Sprintf("memory out of range (%d..%d KiB)", lower, hardMaxMemoryKiB)
	}
	return ""
}

func checkVaultLimits(p Params, lim *Limits) error {
	var l Limits
	if lim != nil {
		l = *lim
	}
	l = l.normalized()
	switch {
	case uint64(p.MemoryKiB) > l.MaxMemoryKiB:
		return fmt.Errorf("%w: vault memory_kib %d exceeds local limit %d", ErrResourceLimit, p.MemoryKiB, l.MaxMemoryKiB)
	case p.Time > l.MaxTime:
		return fmt.Errorf("%w: vault time %d exceeds local limit %d", ErrResourceLimit, p.Time, l.MaxTime)
	case uint32(p.Threads) > l.MaxThreads:
		return fmt.Errorf("%w: vault threads %d exceeds local limit %d", ErrResourceLimit, p.Threads, l.MaxThreads)
	}
	return nil
}

func vaultKDF(passNorm []byte, salt [16]byte, nonce [24]byte, p Params) ([32]byte, error) {
	var vk [32]byte
	av := argon2.IDKey(passNorm, salt[:], p.Time, p.MemoryKiB, p.Threads, 32)
	defer zero(av)
	rd := hkdf.New(sha256.New, av, salt[:], vaultKeyLabel)
	if _, err := io.ReadFull(rd, vk[:]); err != nil {
		return vk, fmt.Errorf("argoseal: vault HKDF failed: %w", err)
	}
	return vk, nil
}

func vaultJSON(seed []byte) ([]byte, error) {
	if len(seed) != xwing.SeedSize {
		return nil, fmt.Errorf("%w: identity seed has invalid length", ErrInvalidArgument)
	}
	out, err := json.Marshal(struct {
		Version      int    `json:"version"`
		IdentitySeed string `json:"identity_seed"`
	}{Version: 1, IdentitySeed: base64.StdEncoding.EncodeToString(seed)})
	if err != nil {
		return nil, fmt.Errorf("argoseal: could not encode vault identity record")
	}
	if len(out) > vaultMaxPlaintext {
		return nil, fmt.Errorf("%w: vault identity record exceeds %d bytes", ErrResourceLimit, vaultMaxPlaintext)
	}
	return out, nil
}

func parseVaultJSON(plain []byte) ([]byte, error) {
	if len(plain) > vaultMaxPlaintext {
		return nil, fmt.Errorf("%w: vault identity record exceeds %d bytes", ErrResourceLimit, vaultMaxPlaintext)
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	var rec struct {
		Version      int    `json:"version"`
		IdentitySeed string `json:"identity_seed"`
	}
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("%w: invalid vault identity JSON", ErrFormat)
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing vault identity JSON", ErrFormat)
	}
	if rec.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported vault identity version %d", ErrFormat, rec.Version)
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(rec.IdentitySeed)
	if err != nil || base64.StdEncoding.EncodeToString(seed) != rec.IdentitySeed || len(seed) != xwing.SeedSize {
		return nil, fmt.Errorf("%w: invalid vault identity seed", ErrFormat)
	}
	return seed, nil
}

// Vault is an unlocked local X-Wing identity. It is not a password cache and
// cannot be serialized back to plaintext.
type Vault struct {
	dk        *xwing.DecapsulationKey
	recipient RecipientPublic
	closed    bool
}

// Recipient returns a copy of the public recipient binding, or nil after Close.
func (v *Vault) Recipient() *RecipientPublic {
	if v == nil || v.closed || v.dk == nil {
		return nil
	}
	return &RecipientPublic{PublicKey: append([]byte(nil), v.recipient.PublicKey...), Hint: v.recipient.Hint}
}

// Close invalidates v and drops the public/key references so it cannot be used
// again. The pinned xwing.DecapsulationKey does not expose a zeroization API,
// so its internal private-key material is left to the Go GC rather than being
// wiped here; callers needing memory-forensic resistance must use OS-level
// protections (locked memory, encrypted swap, no core dumps). This is a
// best-effort invalidation, not a guarantee of secure erasure.
func (v *Vault) Close() {
	if v == nil {
		return
	}
	v.closed = true
	v.dk = nil
	for i := range v.recipient.PublicKey {
		v.recipient.PublicKey[i] = 0
	}
	v.recipient.PublicKey = nil
	v.recipient.Hint = [16]byte{}
}

func (v *Vault) decapsulationKey() (*xwing.DecapsulationKey, error) {
	if v == nil || v.closed || v.dk == nil {
		return nil, fmt.Errorf("%w: vault is closed or nil", ErrInvalidArgument)
	}
	return v.dk, nil
}

// CreateVault creates a new password-protected local A2 identity Vault.
func CreateVault(passphrase []byte, params Params, limits *Limits) (vaultBytes []byte, recipient *RecipientPublic, err error) {
	if params == (Params{}) {
		params = DefaultParams()
	} else if msg := vaultParamsProblem(params); msg != "" {
		return nil, nil, fmt.Errorf("%w: %s", ErrInvalidArgument, msg)
	}
	if err := checkVaultLimits(params, limits); err != nil {
		return nil, nil, err
	}
	pw, err := normalizePassphrase(passphrase, true)
	if err != nil {
		return nil, nil, err
	}
	defer zero(pw)

	dk, err := xwing.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("argoseal: generate X-Wing identity: %w", err)
	}
	seed := append([]byte(nil), dk.Bytes()...)
	defer zero(seed)
	r, err := recipientFromEncapsulationKey(dk.EncapsulationKey())
	if err != nil {
		return nil, nil, err
	}

	var head [vaultHeaderSize]byte
	copy(head[0:8], []byte("ARGVAULT"))
	binary.BigEndian.PutUint16(head[8:10], vaultVersion)
	binary.BigEndian.PutUint16(head[10:12], vaultKDFID)
	binary.BigEndian.PutUint16(head[12:14], 0)
	binary.BigEndian.PutUint16(head[14:16], 0)
	binary.BigEndian.PutUint32(head[16:20], params.MemoryKiB)
	binary.BigEndian.PutUint32(head[20:24], params.Time)
	head[24] = params.Threads
	if _, err := io.ReadFull(rand.Reader, head[28:44]); err != nil {
		return nil, nil, fmt.Errorf("argoseal: random source failed for vault salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, head[44:68]); err != nil {
		return nil, nil, fmt.Errorf("argoseal: random source failed for vault nonce: %w", err)
	}
	var salt [16]byte
	var nonce [24]byte
	copy(salt[:], head[28:44])
	copy(nonce[:], head[44:68])
	vk, err := vaultKDF(pw, salt, nonce, params)
	if err != nil {
		return nil, nil, err
	}
	defer clearKey(&vk)
	plain, err := vaultJSON(seed)
	if err != nil {
		return nil, nil, err
	}
	defer zero(plain)
	aead, err := chacha20poly1305.NewX(vk[:])
	if err != nil {
		return nil, nil, fmt.Errorf("argoseal: initialize vault XChaCha20-Poly1305: %w", err)
	}
	out := make([]byte, 0, vaultHeaderSize+len(plain)+16)
	out = append(out, head[:]...)
	out = aead.Seal(out, nonce[:], plain, head[:])
	if len(out) < vaultMinFileSize || len(out) > vaultMaxFileSize {
		return nil, nil, fmt.Errorf("%w: vault file size out of range", ErrResourceLimit)
	}
	return out, r, nil
}

// ParseVault strictly validates a Vault header and KDF limits, then unlocks its
// identity with one Argon2id invocation. All authentication failures are
// reported as ErrAuthentication.
func ParseVault(vaultBytes, passphrase []byte, limits *Limits) (*Vault, error) {
	if len(vaultBytes) < A2HeaderPrefixSize {
		return nil, fmt.Errorf("%w: incomplete vault header", ErrTruncated)
	}
	if len(vaultBytes) > vaultMaxFileSize {
		return nil, fmt.Errorf("%w: vault file exceeds %d bytes", ErrResourceLimit, vaultMaxFileSize)
	}
	if len(vaultBytes) < vaultMinFileSize {
		return nil, fmt.Errorf("%w: vault is shorter than header plus AEAD tag", ErrTruncated)
	}
	head := vaultBytes[:vaultHeaderSize]
	if !bytes.Equal(head[0:8], []byte("ARGVAULT")) {
		return nil, fmt.Errorf("%w: not an ARGVAULT file", ErrUnsupported)
	}
	if binary.BigEndian.Uint16(head[8:10]) != vaultVersion {
		return nil, fmt.Errorf("%w: unsupported vault version", ErrUnsupported)
	}
	if binary.BigEndian.Uint16(head[10:12]) != vaultKDFID {
		return nil, fmt.Errorf("%w: unsupported vault kdf_id", ErrUnsupported)
	}
	if binary.BigEndian.Uint16(head[12:14]) != 0 || binary.BigEndian.Uint16(head[14:16]) != 0 {
		return nil, fmt.Errorf("%w: vault flags/reserved0 must be zero", ErrFormat)
	}
	p := Params{
		MemoryKiB: binary.BigEndian.Uint32(head[16:20]),
		Time:      binary.BigEndian.Uint32(head[20:24]),
		Threads:   head[24],
	}
	if head[25] != 0 || head[26] != 0 || head[27] != 0 {
		return nil, fmt.Errorf("%w: vault reserved1 must be zero", ErrFormat)
	}
	if msg := vaultParamsProblem(p); msg != "" {
		return nil, fmt.Errorf("%w: %s", ErrFormat, msg)
	}
	if err := checkVaultLimits(p, limits); err != nil {
		return nil, err
	}
	pw, err := normalizePassphrase(passphrase, false)
	if err != nil {
		return nil, err
	}
	defer zero(pw)
	var salt [16]byte
	var nonce [24]byte
	copy(salt[:], head[28:44])
	copy(nonce[:], head[44:68])
	vk, err := vaultKDF(pw, salt, nonce, p)
	if err != nil {
		return nil, err
	}
	defer clearKey(&vk)
	aead, err := chacha20poly1305.NewX(vk[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize vault XChaCha20-Poly1305: %w", err)
	}
	plain, err := aead.Open(nil, nonce[:], vaultBytes[vaultHeaderSize:], head)
	if err != nil {
		return nil, fmt.Errorf("%w: vault could not be unlocked", ErrAuthentication)
	}
	defer zero(plain)
	seed, err := parseVaultJSON(plain)
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	dk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid vault identity seed", ErrFormat)
	}
	r, err := recipientFromEncapsulationKey(dk.EncapsulationKey())
	if err != nil {
		return nil, err
	}
	return &Vault{dk: dk, recipient: *r}, nil
}
