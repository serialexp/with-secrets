package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Version 1 envelopes are read only to migrate them to the current format.
// Their layout (all integers big-endian):
//
//	magic        [4]byte   "WSEC"
//	version      uint8     1
//	argonTime    uint32
//	argonMemory  uint32
//	argonThreads uint8
//	salt         [16]byte  Argon2id salt
//	credIDLen    uint16
//	credID       [credIDLen]byte   the single FIDO2 credential
//	hmacSalt     [32]byte
//	nonce        [24]byte
//	indexLen     uint32
//	index        [indexLen]byte
//	ciphertext   [...]byte
//
// with masterKey = HKDF-SHA256(ikm=hmacOut, salt=passKey, info="with-secrets/v1/masterkey").

const (
	versionV1  = 1
	hkdfInfoV1 = "with-secrets/v1/masterkey"
)

// V1Header is the header of a version 1 envelope.
type V1Header struct {
	Params   Params
	Salt     []byte
	CredID   []byte
	HMACSalt []byte
	Nonce    []byte
}

// DerivePassKey stretches the passphrase for a version 1 envelope.
func (h V1Header) DerivePassKey(passphrase []byte) []byte {
	return stretch(passphrase, h.Params, h.Salt)
}

// ParseV1Header reads a version 1 envelope's header, returning it with the
// ciphertext and the authenticated prefix.
func ParseV1Header(data []byte) (h V1Header, ciphertext, aad []byte, err error) {
	fail := func(e error) (V1Header, []byte, []byte, error) { return V1Header{}, nil, nil, e }
	r := bytes.NewReader(data)
	readN := func(n int) ([]byte, bool) {
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err == nil
	}

	var gotMagic [4]byte
	if _, err := io.ReadFull(r, gotMagic[:]); err != nil {
		return fail(ErrTruncated)
	}
	if gotMagic != magic {
		return fail(ErrBadMagic)
	}
	ver, err := r.ReadByte()
	if err != nil {
		return fail(ErrTruncated)
	}
	if ver != versionV1 {
		return fail(fmt.Errorf("%w: %d (expected a version 1 store)", ErrBadVersion, ver))
	}
	if err := binary.Read(r, binary.BigEndian, &h.Params.Time); err != nil {
		return fail(ErrTruncated)
	}
	if err := binary.Read(r, binary.BigEndian, &h.Params.Memory); err != nil {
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
	var credLen uint16
	if err := binary.Read(r, binary.BigEndian, &credLen); err != nil {
		return fail(ErrTruncated)
	}
	if h.CredID, ok = readN(int(credLen)); !ok || credLen == 0 {
		return fail(ErrTruncated)
	}
	if h.HMACSalt, ok = readN(hmacSaltLen); !ok {
		return fail(ErrTruncated)
	}
	if h.Nonce, ok = readN(nonceLen); !ok {
		return fail(ErrTruncated)
	}
	var idxLen uint32
	if err := binary.Read(r, binary.BigEndian, &idxLen); err != nil {
		return fail(ErrTruncated)
	}
	if int64(idxLen) > int64(r.Len()) {
		return fail(ErrTruncated)
	}
	idxBytes, _ := readN(int(idxLen))
	var idx Index
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return fail(fmt.Errorf("store: malformed index: %w", err))
	}
	headerLen := len(data) - r.Len()
	return h, data[headerLen:], data[:headerLen], nil
}

// combineKeyV1 is version 1's master key derivation.
func combineKeyV1(passKey, hmacOut []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, hmacOut, passKey, []byte(hkdfInfoV1))
	key := make([]byte, keyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Migrate converts a version 1 envelope to the current format. passKey is
// V1Header.DerivePassKey(passphrase) and hmacOut the touch for the v1
// credential and hmac salt. The passphrase is unchanged (same Argon2id salt and
// params); the v1 credential becomes the only slot, named label, and keeps its
// hmac salt, so that one touch both opens the old store and wraps the fresh
// hardware key. The new envelope is verified to reopen through that slot
// before it is returned.
func Migrate(data, passKey, hmacOut []byte, label string) ([]byte, error) {
	v1, ct, aad, err := ParseV1Header(data)
	if err != nil {
		return nil, err
	}
	oldKey, err := combineKeyV1(passKey, hmacOut)
	if err != nil {
		return nil, err
	}
	plaintext, err := open(oldKey, v1.Nonce, ct, aad)
	Zero(oldKey)
	if err != nil {
		return nil, err
	}
	s, err := decode(plaintext)
	Zero(plaintext)
	if err != nil {
		return nil, err
	}

	h := Header{
		Params:   v1.Params,
		Salt:     bytes.Clone(v1.Salt),
		HMACSalt: bytes.Clone(v1.HMACSalt),
	}
	hk, err := NewHardwareKey()
	if err != nil {
		return nil, err
	}
	defer Zero(hk)
	if err := h.AddSlot(label, v1.CredID, hmacOut, hk); err != nil {
		return nil, err
	}
	out, err := seal(passKey, hk, h, s)
	if err != nil {
		return nil, err
	}
	if _, err := verifyEnvelope(out, passKey, hk, map[int][]byte{0: hmacOut}); err != nil {
		return nil, err
	}
	return out, nil
}
