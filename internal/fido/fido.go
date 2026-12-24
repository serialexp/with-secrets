// Package fido wraps libfido2 to use a YubiKey's FIDO2 hmac-secret extension as
// a hardware key-derivation factor.
//
// Two operations are exposed:
//
//   - FindNew picks the connected key not yet registered with a store, and
//     NewDevice.Enroll creates a non-resident credential carrying the
//     hmac-secret extension on it and returns its credential id. Run once per
//     YubiKey registered with a store.
//   - Find picks a connected key holding one of the store's credentials, and
//     Device.HMACSecret feeds it a salt and returns the deterministic 32-byte
//     hmac-secret output.
//
// Both require a physical touch. The credential's private key never leaves the
// device; the credential id is not secret and is stored in the envelope header.
//
// Several YubiKeys may be plugged in at once. Before asking for a touch, each
// connected authenticator is checked silently (an assertion with user presence
// off, which needs no touch and yields no secret) for which of the store's
// credentials it holds. Find then picks a registered key and FindNew the one
// key that is not yet registered, so adding a key needs no unplugging.
package fido

/*
#cgo pkg-config: libfido2
#include <fido.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"unsafe"
)

const (
	// RelyingPartyID identifies this tool's credentials on the authenticator.
	RelyingPartyID = "with-secrets"
	rpName         = "with-secrets local secrets"

	// SaltLen is the required hmac-secret salt length (single salt).
	SaltLen = 32
	// outputLen is the hmac-secret output length for a single salt.
	outputLen = 32

	clientDataHashLen = 32

	// maxDevices is how many connected authenticators are considered.
	maxDevices = 8
)

// userHandle is a fixed, non-secret user id. It is arbitrary for a
// non-resident credential but must be set for makeCredential.
var userHandle = []byte("with-secrets")

var initOnce sync.Once

func ensureInit() { initOnce.Do(func() { C.fido_init(0) }) }

// ErrNoDevice is returned when no FIDO2 authenticator is connected.
var ErrNoDevice = errors.New("fido: no FIDO2 authenticator found (is your YubiKey plugged in?)")

func fidoErr(prefix string, code C.int) error {
	if code == C.FIDO_OK {
		return nil
	}
	return fmt.Errorf("%s: %s", prefix, C.GoString(C.fido_strerr(code)))
}

// devicePaths returns the paths of all connected authenticators.
func devicePaths() ([]string, error) {
	ensureInit()
	devlist := C.fido_dev_info_new(maxDevices)
	if devlist == nil {
		return nil, errors.New("fido: fido_dev_info_new failed")
	}
	defer C.fido_dev_info_free(&devlist, maxDevices)

	var found C.size_t
	if code := C.fido_dev_info_manifest(devlist, maxDevices, &found); code != C.FIDO_OK {
		return nil, fidoErr("fido: enumerate", code)
	}
	var paths []string
	for i := C.size_t(0); i < found; i++ {
		di := C.fido_dev_info_ptr(devlist, i)
		if di == nil {
			continue
		}
		paths = append(paths, C.GoString(C.fido_dev_info_path(di)))
	}
	if len(paths) == 0 {
		return nil, ErrNoDevice
	}
	return paths, nil
}

// openDevice opens the authenticator at path and returns it with a close func.
func openDevice(path string) (*C.fido_dev_t, func(), error) {
	ensureInit()
	dev := C.fido_dev_new()
	if dev == nil {
		return nil, nil, errors.New("fido: fido_dev_new failed")
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	if code := C.fido_dev_open(dev, cPath); code != C.FIDO_OK {
		C.fido_dev_free(&dev)
		return nil, nil, fidoErr("fido: open device", code)
	}
	closeFn := func() {
		C.fido_dev_close(dev)
		C.fido_dev_free(&dev)
	}
	return dev, closeFn, nil
}

// devInfo is what an authenticator reports about itself (getInfo).
type devInfo struct {
	// maxCredList is how many credentials it accepts in one allow or exclude
	// list, or 0 if it doesn't say.
	maxCredList int
	// extensions are the extension names it supports.
	extensions []string
}

// deviceInfo asks the authenticator about itself; a failure yields the zero
// devInfo (no limits known, no extensions assumed).
func deviceInfo(dev *C.fido_dev_t) devInfo {
	ci := C.fido_cbor_info_new()
	if ci == nil {
		return devInfo{}
	}
	defer C.fido_cbor_info_free(&ci)
	if C.fido_dev_get_cbor_info(dev, ci) != C.FIDO_OK {
		return devInfo{}
	}
	var info devInfo
	n := C.fido_cbor_info_maxcredcntlst(ci)
	if n > 1<<16 {
		n = 1 << 16
	}
	info.maxCredList = int(n)
	if ptr, cnt := C.fido_cbor_info_extensions_ptr(ci), C.fido_cbor_info_extensions_len(ci); ptr != nil {
		for _, e := range unsafe.Slice(ptr, int(cnt)) {
			info.extensions = append(info.extensions, C.GoString(e))
		}
	}
	return info
}

// withC copies b into C memory for the duration of f. libfido2's setters copy
// what they are given, so the buffer is freed as soon as f returns.
func withC(b []byte, f func(p *C.uchar, n C.size_t) C.int) C.int {
	p := C.CBytes(b)
	defer C.free(p)
	return f((*C.uchar)(p), C.size_t(len(b)))
}

// newAssert builds an assertion request for this tool's relying party,
// allowing the given credentials. With up false it asks for no user presence
// (a silent check); a non-nil salt requests the hmac-secret extension.
func newAssert(creds [][]byte, clientDataHash []byte, up bool, salt []byte) (*C.fido_assert_t, func(), error) {
	assert := C.fido_assert_new()
	if assert == nil {
		return nil, nil, errors.New("fido: fido_assert_new failed")
	}
	free := func() { C.fido_assert_free(&assert) }
	fail := func(err error) (*C.fido_assert_t, func(), error) {
		free()
		return nil, nil, err
	}

	if code := withC(clientDataHash, func(p *C.uchar, n C.size_t) C.int {
		return C.fido_assert_set_clientdata_hash(assert, p, n)
	}); code != C.FIDO_OK {
		return fail(fidoErr("fido: set clientdata hash", code))
	}
	cRPID := C.CString(RelyingPartyID)
	defer C.free(unsafe.Pointer(cRPID))
	if code := C.fido_assert_set_rp(assert, cRPID); code != C.FIDO_OK {
		return fail(fidoErr("fido: set rp", code))
	}
	for _, cred := range creds {
		if code := withC(cred, func(p *C.uchar, n C.size_t) C.int {
			return C.fido_assert_allow_cred(assert, p, n)
		}); code != C.FIDO_OK {
			return fail(fidoErr("fido: allow cred", code))
		}
	}
	if salt != nil {
		if code := C.fido_assert_set_extensions(assert, C.FIDO_EXT_HMAC_SECRET); code != C.FIDO_OK {
			return fail(fidoErr("fido: set extensions", code))
		}
		if code := withC(salt, func(p *C.uchar, n C.size_t) C.int {
			return C.fido_assert_set_hmac_salt(assert, p, n)
		}); code != C.FIDO_OK {
			return fail(fidoErr("fido: set hmac salt", code))
		}
	}
	opt := C.fido_opt_t(C.FIDO_OPT_FALSE)
	if up {
		opt = C.FIDO_OPT_TRUE
	}
	if code := C.fido_assert_set_up(assert, opt); code != C.FIDO_OK {
		return fail(fidoErr("fido: set up", code))
	}
	return assert, free, nil
}

// randCDH returns a random client data hash for a silent check.
func randCDH() ([]byte, error) {
	b := make([]byte, clientDataHashLen)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

// probeDevice silently checks which of creds the authenticator at path holds.
// Each credential is checked on its own, since authenticators cap how many
// credentials one request may list. No touch is needed and no secret is
// produced.
func probeDevice(path string, creds [][]byte) devState {
	st := devState{path: path, match: -1}
	if len(creds) == 0 {
		return st
	}
	dev, closeDev, err := openDevice(path)
	if err != nil {
		st.err = err
		return st
	}
	defer closeDev()
	cdh, err := randCDH()
	if err != nil {
		st.err = err
		return st
	}
	for i, cred := range creds {
		assert, free, err := newAssert([][]byte{cred}, cdh, false, nil)
		if err != nil {
			st.err = err
			return st
		}
		code := C.fido_dev_get_assert(dev, assert, nil)
		free()
		switch code {
		case C.FIDO_OK:
			st.match = i
			return st
		case C.FIDO_ERR_NO_CREDENTIALS:
			continue
		default:
			st.err = fidoErr("fido: silent check", code)
			return st
		}
	}
	return st
}

// probeAll silently checks every connected authenticator for creds.
func probeAll(creds [][]byte) ([]devState, error) {
	paths, err := devicePaths()
	if err != nil {
		return nil, err
	}
	states := make([]devState, len(paths))
	for i, p := range paths {
		states[i] = probeDevice(p, creds)
	}
	return states, nil
}

// NewDevice is a connected YubiKey chosen by FindNew to enroll a credential on.
type NewDevice struct {
	path    string
	exclude [][]byte
	checked bool
	info    devInfo
	noMC    bool
}

// ErrAlreadyRegistered is returned by Enroll when the key already holds one of
// the store's credentials.
var ErrAlreadyRegistered = errors.New("fido: this YubiKey is already registered with the store")

// OneTouch reports whether Enroll will ask the key for its hmac-secret output
// in the same touch that creates the credential: the key supports the
// hmac-secret-mc extension (CTAP 2.2) and WithoutOneTouch wasn't used. Enroll
// can still return no output, see there.
func (d NewDevice) OneTouch() bool { return !d.noMC && supportsHMACSecretMC(d.info.extensions) }

// WithoutOneTouch returns d with hmac-secret-mc disabled, for retrying a key
// that advertises the extension but failed to enroll with it.
func (d NewDevice) WithoutOneTouch() NewDevice {
	d.noMC = true
	return d
}

// FindNew silently (no touch) picks the one connected authenticator holding
// none of exclude (the store's existing credentials; nil for a new store).
// Returns ErrNoDevice when nothing is connected, ErrNoNewDevice when every
// connected key is registered, and ErrSeveralNewDevices when it is ambiguous.
func FindNew(exclude [][]byte) (NewDevice, error) {
	states, err := probeAll(exclude)
	if err != nil {
		return NewDevice{}, err
	}
	path, checked, err := pickEnrollDevice(states)
	if err != nil {
		return NewDevice{}, err
	}
	dev, closeDev, err := openDevice(path)
	if err != nil {
		return NewDevice{}, err
	}
	defer closeDev()
	return NewDevice{path: path, exclude: exclude, checked: checked, info: deviceInfo(dev)}, nil
}

// Enroll creates a non-resident hmac-secret credential on this key and returns
// its id. Requires a physical touch. clientDataHash is a caller-supplied
// 32-byte value (its content is irrelevant here; we do not verify
// attestation). The store's credentials are also handed to the authenticator
// as an exclude list, so it refuses to enroll twice.
//
// When the key supports hmac-secret-mc (see OneTouch), the same touch also
// evaluates hmac-secret for salt, and hmacOut is that output: the same value
// a later assertion without user verification returns for this credential and
// salt. hmacOut is nil when the key lacks the extension, or when it performed
// user verification (its output would then differ from the touch-only
// assertions ws uses); the caller then asks for a second touch. The caller
// owns (and must zero) hmacOut.
func (d NewDevice) Enroll(clientDataHash, salt []byte) (credID, hmacOut []byte, err error) {
	if len(clientDataHash) != clientDataHashLen {
		return nil, nil, fmt.Errorf("fido: client data hash must be %d bytes", clientDataHashLen)
	}
	if len(salt) != SaltLen {
		return nil, nil, fmt.Errorf("fido: salt must be %d bytes", SaltLen)
	}
	dev, closeDev, err := openDevice(d.path)
	if err != nil {
		return nil, nil, err
	}
	defer closeDev()
	exclude, err := excludeList(d.exclude, d.checked, d.info.maxCredList)
	if err != nil {
		return nil, nil, err
	}
	withMC := d.OneTouch()

	cred := C.fido_cred_new()
	if cred == nil {
		return nil, nil, errors.New("fido: fido_cred_new failed")
	}
	defer C.fido_cred_free(&cred)

	if code := C.fido_cred_set_type(cred, C.COSE_ES256); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set type", code)
	}
	if code := withC(clientDataHash, func(p *C.uchar, n C.size_t) C.int {
		return C.fido_cred_set_clientdata_hash(cred, p, n)
	}); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set clientdata hash", code)
	}

	cRPID := C.CString(RelyingPartyID)
	defer C.free(unsafe.Pointer(cRPID))
	cRPName := C.CString(rpName)
	defer C.free(unsafe.Pointer(cRPName))
	if code := C.fido_cred_set_rp(cred, cRPID, cRPName); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set rp", code)
	}

	cUserName := C.CString(RelyingPartyID)
	defer C.free(unsafe.Pointer(cUserName))
	if code := withC(userHandle, func(p *C.uchar, n C.size_t) C.int {
		return C.fido_cred_set_user(cred, p, n, cUserName, cUserName, nil)
	}); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set user", code)
	}

	for _, ex := range exclude {
		if code := withC(ex, func(p *C.uchar, n C.size_t) C.int {
			return C.fido_cred_exclude(cred, p, n)
		}); code != C.FIDO_OK {
			return nil, nil, fidoErr("fido: exclude cred", code)
		}
	}

	ext := C.int(C.FIDO_EXT_HMAC_SECRET)
	if withMC {
		ext |= C.FIDO_EXT_HMAC_SECRET_MC
		if code := withC(salt, func(p *C.uchar, n C.size_t) C.int {
			return C.fido_cred_set_hmac_salt(cred, p, n)
		}); code != C.FIDO_OK {
			return nil, nil, fidoErr("fido: set hmac salt", code)
		}
	}
	if code := C.fido_cred_set_extensions(cred, ext); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set extensions", code)
	}
	// Non-resident: nothing stored on the key; id lives in our envelope.
	if code := C.fido_cred_set_rk(cred, C.FIDO_OPT_FALSE); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set rk", code)
	}
	// No user verification (this key has no PIN); touch only.
	if code := C.fido_cred_set_uv(cred, C.FIDO_OPT_OMIT); code != C.FIDO_OK {
		return nil, nil, fidoErr("fido: set uv", code)
	}

	switch code := C.fido_dev_make_cred(dev, cred, nil); code {
	case C.FIDO_OK:
	case C.FIDO_ERR_CREDENTIAL_EXCLUDED:
		return nil, nil, ErrAlreadyRegistered
	default:
		return nil, nil, fidoErr("fido: make credential", code)
	}

	idPtr := C.fido_cred_id_ptr(cred)
	idLen := C.fido_cred_id_len(cred)
	if idPtr == nil || idLen == 0 {
		return nil, nil, errors.New("fido: authenticator returned empty credential id")
	}
	credID = C.GoBytes(unsafe.Pointer(idPtr), C.int(idLen))

	if withMC {
		outPtr := C.fido_cred_hmac_secret_ptr(cred)
		outLen := int(C.fido_cred_hmac_secret_len(cred))
		if mcOutputUsable(uint8(C.fido_cred_flags(cred)), outPtr != nil, outLen) {
			hmacOut = C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen))
		}
	}
	return credID, hmacOut, nil
}

// Device is a connected YubiKey chosen by Find to answer for a store's
// credentials.
type Device struct {
	path  string
	creds [][]byte
	// Match is the index in creds of the credential this key holds, or -1 when
	// the key could not be checked silently; HMACSecret then offers all creds.
	Match int
}

// Find silently (no touch) picks a connected YubiKey holding one of creds.
// Returns ErrNoDevice when nothing is connected and ErrNotRegistered when no
// connected key holds any of creds.
func Find(creds [][]byte) (Device, error) {
	if len(creds) == 0 {
		return Device{}, errors.New("fido: no credentials to use")
	}
	for _, c := range creds {
		if len(c) == 0 {
			return Device{}, errors.New("fido: empty credential id")
		}
	}
	states, err := probeAll(creds)
	if err != nil {
		return Device{}, err
	}
	path, match, err := pickAssertDevice(states)
	if err != nil {
		return Device{}, err
	}
	return Device{path: path, creds: creds, Match: match}, nil
}

// HMACSecret returns the 32-byte hmac-secret output for salt from this key,
// along with the index (into the creds given to Find) of the credential that
// answered. Requires a physical touch. Deterministic: same key + credID + salt
// always yields the same output.
func (d Device) HMACSecret(salt, clientDataHash []byte) (int, []byte, error) {
	if len(salt) != SaltLen {
		return -1, nil, fmt.Errorf("fido: salt must be %d bytes", SaltLen)
	}
	if len(clientDataHash) != clientDataHashLen {
		return -1, nil, fmt.Errorf("fido: client data hash must be %d bytes", clientDataHashLen)
	}
	creds, match := d.creds, d.Match
	allow := creds
	if match >= 0 {
		allow = creds[match : match+1]
	}

	dev, closeDev, err := openDevice(d.path)
	if err != nil {
		return -1, nil, err
	}
	defer closeDev()
	if limit := deviceInfo(dev).maxCredList; limit > 0 && len(allow) > limit {
		return -1, nil, fmt.Errorf("fido: this security key can't be checked without a touch and accepts only %d of the store's %d credentials at once", limit, len(allow))
	}

	// Require user presence (touch).
	assert, free, err := newAssert(allow, clientDataHash, true, salt)
	if err != nil {
		return -1, nil, err
	}
	defer free()

	switch code := C.fido_dev_get_assert(dev, assert, nil); code {
	case C.FIDO_OK:
	case C.FIDO_ERR_NO_CREDENTIALS:
		return -1, nil, ErrNotRegistered
	default:
		return -1, nil, fidoErr("fido: get assertion", code)
	}

	if match < 0 {
		match = assertedCred(assert, creds)
		if match < 0 {
			return -1, nil, errors.New("fido: authenticator answered with an unknown credential")
		}
	}

	outPtr := C.fido_assert_hmac_secret_ptr(assert, 0)
	outLen := C.fido_assert_hmac_secret_len(assert, 0)
	if outPtr == nil || outLen != outputLen {
		return -1, nil, fmt.Errorf("fido: unexpected hmac-secret output length %d", int(outLen))
	}
	return match, C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
}

// assertedCred returns the index in creds of the credential an assertion
// used, or -1. An authenticator may leave the credential out of its answer when
// only one was allowed.
func assertedCred(assert *C.fido_assert_t, creds [][]byte) int {
	idPtr := C.fido_assert_id_ptr(assert, 0)
	idLen := C.fido_assert_id_len(assert, 0)
	if idPtr == nil || idLen == 0 {
		if len(creds) == 1 {
			return 0
		}
		return -1
	}
	id := C.GoBytes(unsafe.Pointer(idPtr), C.int(idLen))
	for i, c := range creds {
		if bytes.Equal(c, id) {
			return i
		}
	}
	return -1
}
