// Package store defines the on-disk encrypted secrets store.
//
// Envelope format, version 2 (all integers big-endian):
//
//	magic        [4]byte   "WSEC"
//	version      uint8     2
//	argonTime    uint32    Argon2id iterations
//	argonMemory  uint32    Argon2id memory in KiB
//	argonThreads uint8     Argon2id parallelism
//	salt         [16]byte  Argon2id salt (fixed until the passphrase is rotated)
//	flags        uint8     bit 0: re-key needed (a key was removed without a re-key)
//	hmacSalt     [32]byte  salt fed to every YubiKey's hmac-secret extension
//	slotCount    uint8     number of registered YubiKeys (1..8)
//	slots        [slotCount]:
//	    labelLen   uint8
//	    label      [labelLen]byte  name of the key, e.g. "primary" (see ValidLabel)
//	    credIDLen  uint16
//	    credID     [credIDLen]byte FIDO2 non-resident credential id
//	    wrapNonce  [24]byte        XChaCha20-Poly1305 nonce for this slot's wrap
//	    wrapped    [48]byte        AEAD(kek, hardwareKey), see below
//	nonce        [24]byte  XChaCha20-Poly1305 nonce for the payload (fresh per seal)
//	indexLen     uint32
//	index        [indexLen]byte    cleartext JSON: scope + secret NAMES (no values)
//	ciphertext   [...]byte         AEAD(secrets-json)
//
// The index is cleartext by design: it lets `list` and `scopes` enumerate scope
// and secret names without a passphrase or a touch. Only values are encrypted.
// Names are already visible in committed .secrets manifests, so this leaks
// nothing new. Slot labels are cleartext for the same reason: `ws key list`
// needs no touch.
//
// Key derivation combines two required factors:
//
//	passKey     = Argon2id(passphrase, salt, params)               // what you know
//	hmacOut     = YubiKey hmac-secret(slot.credID, hmacSalt)       // what you have (touch)
//	kek         = HKDF-SHA256(ikm=hmacOut, info="…/slot-kek")
//	hardwareKey = XChaCha20-Poly1305-Open(kek, slot.wrapped, ad="…/slot" || credID)
//	masterKey   = HKDF-SHA256(ikm=hardwareKey, salt=passKey, info="…/masterkey")
//
// hardwareKey is a random 32-byte key; every slot holds a copy of it wrapped for
// that slot's YubiKey, so a touch on any registered key yields it. It plays the
// part the raw hmac-secret output played in version 1: on its own it opens
// nothing, and the passphrase is still required for masterKey.
//
// Everything preceding the ciphertext — header, slots and index — is
// authenticated as AEAD additional data, so params, salts, flags, slots and the
// name index cannot be altered without failing the next decryption. Adding or
// removing a slot therefore needs masterKey, i.e. both factors.
//
// Key management (see keys.go) keeps these properties:
//
//   - Rotate (passphrase) replaces salt and params; slots and hardwareKey stay,
//     so one touch on any key is enough.
//   - AddKey wraps the existing hardwareKey for a new YubiKey.
//   - RemoveKey drops a slot. The removed key could still unwrap hardwareKey from
//     an old copy of the file, so the store is flagged "re-key needed".
//   - Rekey draws a fresh hardwareKey and wraps it for every slot (a touch per
//     key), clearing the flag.
//
// Version 1 stores (one YubiKey, masterKey = HKDF(hmacOut, passKey)) are only
// read by Migrate, see v1.go.
package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// Version is the current envelope version.
	Version = 2

	saltLen        = 16
	hmacSaltLen    = 32
	keyLen         = 32
	nonceLen       = chacha20poly1305.NonceSizeX // 24
	wrappedLen     = keyLen + chacha20poly1305.Overhead
	hardwareKeyLen = keyLen
	hmacOutLen     = 32 // hmac-secret output for one salt

	// MaxSlots is the most YubiKeys one store can register. Enrolling a key
	// hands the authenticator every registered credential to exclude, and
	// YubiKeys accept at most 8 credentials in one such list.
	MaxSlots = 8
	// MaxLabelLen is the longest allowed slot label.
	MaxLabelLen = 32

	flagRekeyNeeded = 1 << 0
	knownFlags      = flagRekeyNeeded

	hkdfInfo   = "with-secrets/v2/masterkey"
	kekInfo    = "with-secrets/v2/slot-kek"
	wrapADInfo = "with-secrets/v2/slot"

	// Bounds on Argon2id params read from a file. They are used before the AEAD
	// can reject a tampered header, so out-of-range values must be refused up
	// front: zero time/threads panic in argon2.IDKey, and huge memory exhausts
	// RAM. The caps sit far above DefaultParams.
	maxArgonTime   = 64
	maxArgonMemory = 4 * 1024 * 1024 // KiB = 4 GiB
)

var magic = [4]byte{'W', 'S', 'E', 'C'}

// Errors returned by the package.
var (
	ErrBadMagic    = errors.New("store: not a with-secrets file (bad magic)")
	ErrBadVersion  = errors.New("store: unsupported envelope version")
	ErrTruncated   = errors.New("store: file is truncated or malformed")
	ErrDecrypt     = errors.New("store: decryption failed (wrong passphrase, wrong key, or tampered file)")
	ErrCredTooLong = errors.New("store: credential id exceeds 65535 bytes")
	// ErrEmptyPassphrase is returned when asked to seal under an empty passphrase.
	ErrEmptyPassphrase = errors.New("store: passphrase must not be empty")
	// ErrBadParams is returned when a header carries unusable Argon2id params.
	ErrBadParams = errors.New("store: Argon2id parameters out of range")
	// ErrNeedsMigration is returned by ParseHeader for a version 1 store.
	ErrNeedsMigration = errors.New("store: this store uses the old version 1 format; run `ws migrate` to upgrade it")
	// ErrBadSlots is returned when a header's YubiKey slots are malformed.
	ErrBadSlots = errors.New("store: malformed YubiKey slots")
	// ErrBadLabel is returned for an unusable slot label.
	ErrBadLabel = errors.New("store: key label must be 1-32 characters of letters, digits, '.', '_' or '-'")
	// ErrDuplicateLabel is returned when a label is already in use.
	ErrDuplicateLabel = errors.New("store: a key with that label is already registered")
	// ErrDuplicateCred is returned when a credential is already registered.
	ErrDuplicateCred = errors.New("store: that YubiKey credential is already registered")
	// ErrTooManySlots is returned when adding past MaxSlots.
	ErrTooManySlots = errors.New("store: too many registered keys")
	// ErrNoSuchKey is returned when no slot has the given label.
	ErrNoSuchKey = errors.New("store: no registered key with that label")
	// ErrLastKey is returned when removing the only registered key.
	ErrLastKey = errors.New("store: refusing to remove the only registered key")
	// ErrBadHMAC is returned for a YubiKey hmac-secret output that can't be
	// real: the wrong length, or all zeros. Wrapping under it would let the
	// passphrase alone open the store.
	ErrBadHMAC = errors.New("store: unusable YubiKey hmac-secret output")
)

// Params holds the Argon2id cost parameters.
type Params struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
}

// DefaultParams returns sensible Argon2id parameters (~64 MiB, 3 passes).
func DefaultParams() Params {
	return Params{Time: 3, Memory: 64 * 1024, Threads: 4}
}

// valid reports whether p is safe to hand to argon2.IDKey: at least one pass
// and one thread, at least 8 KiB per thread (Argon2's minimum), and within the
// time/memory caps.
func (p Params) valid() bool {
	return p.Time >= 1 && p.Time <= maxArgonTime &&
		p.Threads >= 1 &&
		p.Memory >= 8*uint32(p.Threads) && p.Memory <= maxArgonMemory
}

// Slot is one registered YubiKey: its credential and its wrapped copy of the
// store's hardware key.
type Slot struct {
	Label     string
	CredID    []byte
	WrapNonce []byte
	Wrapped   []byte
}

// Header is the non-ciphertext portion of the envelope. Salt and Params are
// fixed until the passphrase is rotated; HMACSalt is fixed for the life of the
// store; Slots change when keys are added, removed or re-keyed. Nonce is
// regenerated on every Encrypt.
type Header struct {
	Params      Params
	Salt        []byte
	RekeyNeeded bool
	HMACSalt    []byte
	Slots       []Slot
	Nonce       []byte
}

// NewHeader builds a header with fresh random salts and no slots, for a new
// store. Register at least one key with AddSlot before sealing.
func NewHeader(params Params) (Header, error) {
	h := Header{
		Params:   params,
		Salt:     make([]byte, saltLen),
		HMACSalt: make([]byte, hmacSaltLen),
		Nonce:    make([]byte, nonceLen),
	}
	if _, err := io.ReadFull(rand.Reader, h.Salt); err != nil {
		return Header{}, err
	}
	if _, err := io.ReadFull(rand.Reader, h.HMACSalt); err != nil {
		return Header{}, err
	}
	return h, nil
}

// NewHardwareKey returns a fresh random hardware key. The caller owns (and must
// Zero) it.
func NewHardwareKey() ([]byte, error) {
	k := make([]byte, hardwareKeyLen)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, err
	}
	return k, nil
}

// clone returns a deep copy of h, so it can be modified without touching the
// caller's slices.
func (h Header) clone() Header {
	c := h
	c.Salt = bytes.Clone(h.Salt)
	c.HMACSalt = bytes.Clone(h.HMACSalt)
	c.Nonce = bytes.Clone(h.Nonce)
	c.Slots = make([]Slot, len(h.Slots))
	for i, s := range h.Slots {
		c.Slots[i] = Slot{
			Label:     s.Label,
			CredID:    bytes.Clone(s.CredID),
			WrapNonce: bytes.Clone(s.WrapNonce),
			Wrapped:   bytes.Clone(s.Wrapped),
		}
	}
	return c
}

// CredIDs returns every slot's credential id, in slot order.
func (h Header) CredIDs() [][]byte {
	out := make([][]byte, len(h.Slots))
	for i, s := range h.Slots {
		out[i] = s.CredID
	}
	return out
}

// Labels returns every slot's label, in slot order.
func (h Header) Labels() []string {
	out := make([]string, len(h.Slots))
	for i, s := range h.Slots {
		out[i] = s.Label
	}
	return out
}

// SlotIndex returns the index of the slot with the given label, or -1.
func (h Header) SlotIndex(label string) int {
	for i, s := range h.Slots {
		if s.Label == label {
			return i
		}
	}
	return -1
}

// ValidLabel reports whether s is usable as a slot label: 1 to MaxLabelLen
// characters of ASCII letters, digits, '.', '_' or '-'.
func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxLabelLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// AddSlot registers a YubiKey: it wraps hk under the key derived from hmacOut
// (the hmac-secret output of credID with h.HMACSalt) and appends the slot.
func (h *Header) AddSlot(label string, credID, hmacOut, hk []byte) error {
	if !ValidLabel(label) {
		return ErrBadLabel
	}
	if len(credID) == 0 {
		return fmt.Errorf("%w: empty credential id", ErrBadSlots)
	}
	if len(credID) > 0xFFFF {
		return ErrCredTooLong
	}
	if len(hk) != hardwareKeyLen {
		return fmt.Errorf("store: hardware key must be %d bytes", hardwareKeyLen)
	}
	if len(h.Slots) >= MaxSlots {
		return ErrTooManySlots
	}
	for _, s := range h.Slots {
		if s.Label == label {
			return ErrDuplicateLabel
		}
		if bytes.Equal(s.CredID, credID) {
			return ErrDuplicateCred
		}
	}
	slot := Slot{Label: label, CredID: bytes.Clone(credID)}
	if err := slot.wrap(hmacOut, hk); err != nil {
		return err
	}
	h.Slots = append(h.Slots, slot)
	return nil
}

// slotKEK derives the key that wraps the hardware key for one YubiKey. Every
// wrap and unwrap goes through here, so this is where an unusable hmacOut is
// refused.
func slotKEK(hmacOut []byte) ([]byte, error) {
	if len(hmacOut) != hmacOutLen || allZero(hmacOut) {
		return nil, ErrBadHMAC
	}
	r := hkdf.New(sha256.New, hmacOut, nil, []byte(kekInfo))
	k := make([]byte, keyLen)
	if _, err := io.ReadFull(r, k); err != nil {
		return nil, err
	}
	return k, nil
}

func allZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return acc == 0
}

// wrapAD binds a slot's wrap to its credential.
func wrapAD(credID []byte) []byte {
	ad := make([]byte, 0, len(wrapADInfo)+1+len(credID))
	ad = append(ad, wrapADInfo...)
	ad = append(ad, 0)
	return append(ad, credID...)
}

// wrap seals hk for this slot under a fresh nonce.
func (s *Slot) wrap(hmacOut, hk []byte) error {
	kek, err := slotKEK(hmacOut)
	if err != nil {
		return err
	}
	defer Zero(kek)
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	s.WrapNonce = nonce
	s.Wrapped = aead.Seal(nil, nonce, hk, wrapAD(s.CredID))
	return nil
}

// UnwrapHardwareKey recovers the hardware key from slot i of h using that
// slot's hmac-secret output. The caller owns (and must Zero) the result.
func UnwrapHardwareKey(h Header, i int, hmacOut []byte) ([]byte, error) {
	if i < 0 || i >= len(h.Slots) {
		return nil, fmt.Errorf("%w: slot %d out of range", ErrBadSlots, i)
	}
	s := h.Slots[i]
	kek, err := slotKEK(hmacOut)
	if err != nil {
		return nil, err
	}
	defer Zero(kek)
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	hk, err := aead.Open(nil, s.WrapNonce, s.Wrapped, wrapAD(s.CredID))
	if err != nil {
		return nil, ErrDecrypt
	}
	return hk, nil
}

// SamePassKDF reports whether a and b stretch a passphrase identically (same
// Argon2id salt and params), i.e. whether a passKey derived for one also applies
// to the other. Ordinary writes and key changes keep this true; a passphrase
// rotation breaks it.
func SamePassKDF(a, b Header) bool {
	return a.Params == b.Params && bytes.Equal(a.Salt, b.Salt)
}

// DerivePassKey stretches the passphrase with Argon2id into a 32-byte key. This
// is the "what you know" half of the master key and the expensive step; it can
// be computed once and cached (e.g. for an interactive session) since on its own
// it cannot decrypt anything without the YubiKey factor.
func DerivePassKey(passphrase []byte, h Header) []byte {
	return stretch(passphrase, h.Params, h.Salt)
}

func stretch(passphrase []byte, p Params, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, p.Time, p.Memory, p.Threads, keyLen)
}

// CombineKey folds the hardware key (unwrapped with a YubiKey touch) into the
// passKey to produce the 32-byte master key. Both factors are required.
func CombineKey(passKey, hk []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, hk, passKey, []byte(hkdfInfo))
	key := make([]byte, keyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// DeriveKey combines the passphrase and the hardware key into the 32-byte
// master key.
func DeriveKey(passphrase, hk []byte, h Header) ([]byte, error) {
	passKey := DerivePassKey(passphrase, h)
	defer Zero(passKey)
	return CombineKey(passKey, hk)
}

// marshalHeader serialises the fixed header prefix (magic through nonce). Encrypt
// appends the length-prefixed index to this to form the AEAD additional data.
func marshalHeader(h Header) ([]byte, error) {
	if len(h.Slots) == 0 || len(h.Slots) > MaxSlots {
		return nil, fmt.Errorf("%w: %d slots", ErrBadSlots, len(h.Slots))
	}
	var b bytes.Buffer
	b.Write(magic[:])
	b.WriteByte(Version)
	_ = binary.Write(&b, binary.BigEndian, h.Params.Time)
	_ = binary.Write(&b, binary.BigEndian, h.Params.Memory)
	b.WriteByte(h.Params.Threads)
	b.Write(h.Salt)
	var flags byte
	if h.RekeyNeeded {
		flags |= flagRekeyNeeded
	}
	b.WriteByte(flags)
	b.Write(h.HMACSalt)
	b.WriteByte(byte(len(h.Slots)))
	for _, s := range h.Slots {
		if !ValidLabel(s.Label) {
			return nil, ErrBadLabel
		}
		if len(s.CredID) > 0xFFFF {
			return nil, ErrCredTooLong
		}
		if len(s.WrapNonce) != nonceLen || len(s.Wrapped) != wrappedLen {
			return nil, fmt.Errorf("%w: slot %q has no wrapped key", ErrBadSlots, s.Label)
		}
		b.WriteByte(byte(len(s.Label)))
		b.WriteString(s.Label)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(s.CredID)))
		b.Write(s.CredID)
		b.Write(s.WrapNonce)
		b.Write(s.Wrapped)
	}
	b.Write(h.Nonce)
	return b.Bytes(), nil
}

// ParseHeader reads the header and cleartext index from data and returns them
// along with the ciphertext and the authenticated prefix (AEAD additional data,
// which spans the header and index). A version 1 store yields ErrNeedsMigration.
func ParseHeader(data []byte) (h Header, idx Index, ciphertext, aad []byte, err error) {
	fail := func(e error) (Header, Index, []byte, []byte, error) {
		return Header{}, Index{}, nil, nil, e
	}
	r := bytes.NewReader(data)
	readN := func(n int) ([]byte, bool) {
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err == nil
	}

	var gotMagic [4]byte
	if _, err = io.ReadFull(r, gotMagic[:]); err != nil {
		return fail(ErrTruncated)
	}
	if gotMagic != magic {
		return fail(ErrBadMagic)
	}

	ver, err := r.ReadByte()
	if err != nil {
		return fail(ErrTruncated)
	}
	if ver == versionV1 {
		return fail(ErrNeedsMigration)
	}
	if ver != Version {
		return fail(fmt.Errorf("%w: %d", ErrBadVersion, ver))
	}

	if err = binary.Read(r, binary.BigEndian, &h.Params.Time); err != nil {
		return fail(ErrTruncated)
	}
	if err = binary.Read(r, binary.BigEndian, &h.Params.Memory); err != nil {
		return fail(ErrTruncated)
	}
	if h.Params.Threads, err = r.ReadByte(); err != nil {
		return fail(ErrTruncated)
	}
	if !h.Params.valid() {
		return fail(fmt.Errorf("%w: %+v", ErrBadParams, h.Params))
	}

	var ok bool
	if h.Salt, ok = readN(saltLen); !ok {
		return fail(ErrTruncated)
	}
	flags, err := r.ReadByte()
	if err != nil {
		return fail(ErrTruncated)
	}
	if flags&^knownFlags != 0 {
		return fail(fmt.Errorf("store: unknown header flags %#x", flags))
	}
	h.RekeyNeeded = flags&flagRekeyNeeded != 0
	if h.HMACSalt, ok = readN(hmacSaltLen); !ok {
		return fail(ErrTruncated)
	}

	n, err := r.ReadByte()
	if err != nil {
		return fail(ErrTruncated)
	}
	if n == 0 || int(n) > MaxSlots {
		return fail(fmt.Errorf("%w: %d slots", ErrBadSlots, n))
	}
	h.Slots = make([]Slot, n)
	for i := range h.Slots {
		ll, err := r.ReadByte()
		if err != nil {
			return fail(ErrTruncated)
		}
		label, ok := readN(int(ll))
		if !ok {
			return fail(ErrTruncated)
		}
		var credLen uint16
		if err := binary.Read(r, binary.BigEndian, &credLen); err != nil {
			return fail(ErrTruncated)
		}
		s := Slot{Label: string(label)}
		if s.CredID, ok = readN(int(credLen)); !ok {
			return fail(ErrTruncated)
		}
		if s.WrapNonce, ok = readN(nonceLen); !ok {
			return fail(ErrTruncated)
		}
		if s.Wrapped, ok = readN(wrappedLen); !ok {
			return fail(ErrTruncated)
		}
		if !ValidLabel(s.Label) || credLen == 0 {
			return fail(fmt.Errorf("%w: slot %d", ErrBadSlots, i))
		}
		for _, prev := range h.Slots[:i] {
			if prev.Label == s.Label || bytes.Equal(prev.CredID, s.CredID) {
				return fail(fmt.Errorf("%w: duplicate slot %q", ErrBadSlots, s.Label))
			}
		}
		h.Slots[i] = s
	}

	if h.Nonce, ok = readN(nonceLen); !ok {
		return fail(ErrTruncated)
	}

	var idxLen uint32
	if err = binary.Read(r, binary.BigEndian, &idxLen); err != nil {
		return fail(ErrTruncated)
	}
	if int64(idxLen) > int64(r.Len()) {
		return fail(ErrTruncated)
	}
	idxBytes, _ := readN(int(idxLen))
	if err = json.Unmarshal(idxBytes, &idx); err != nil {
		return fail(fmt.Errorf("store: malformed index: %w", err))
	}
	if idx.Scopes == nil {
		idx.Scopes = map[string][]string{}
	}

	headerLen := len(data) - r.Len()
	aad = data[:headerLen]
	ciphertext = data[headerLen:]
	return h, idx, ciphertext, aad, nil
}

// Encrypt seals the store under key, generating a fresh nonce. The returned
// bytes are a complete envelope. h is copied; the caller's header is not mutated.
func Encrypt(key []byte, h Header, s *Store) ([]byte, error) {
	plaintext, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	defer Zero(plaintext)

	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	h.Nonce = nonce

	prefix, err := marshalHeader(h)
	if err != nil {
		return nil, err
	}
	idxBytes, err := json.Marshal(s.Index())
	if err != nil {
		return nil, err
	}
	// AAD spans the header and the cleartext index.
	aad := make([]byte, 0, len(prefix)+4+len(idxBytes))
	aad = append(aad, prefix...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(idxBytes)))
	aad = append(aad, idxBytes...)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, len(aad)+len(sealed))
	out = append(out, aad...)
	out = append(out, sealed...)
	return out, nil
}

// Decrypt opens the ciphertext with key and returns the store.
func Decrypt(key []byte, h Header, ciphertext, aad []byte) (*Store, error) {
	plaintext, err := open(key, h.Nonce, ciphertext, aad)
	if err != nil {
		return nil, err
	}
	defer Zero(plaintext)
	return decode(plaintext)
}

func decode(plaintext []byte) (*Store, error) {
	s := NewStore()
	if err := json.Unmarshal(plaintext, s); err != nil {
		return nil, err
	}
	s.ensure()
	return s, nil
}

// Check reports whether key opens the envelope, without decoding the payload
// (the plaintext is zeroed immediately). Use it when only the factors need
// validating, so no unzeroable copy of the secrets is left in memory.
func Check(key []byte, h Header, ciphertext, aad []byte) error {
	plaintext, err := open(key, h.Nonce, ciphertext, aad)
	if err != nil {
		return err
	}
	Zero(plaintext)
	return nil
}

// open authenticates and decrypts the ciphertext, returning the raw plaintext
// JSON. The caller owns (and must Zero) it.
func open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// Zero overwrites b with zeros. Best-effort defence against secrets lingering
// in memory.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
