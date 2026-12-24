package fido

import (
	"errors"
	"fmt"
)

// Errors describing which authenticators are connected.
var (
	// ErrNotRegistered is returned when authenticators are connected but none
	// holds any of the store's credentials.
	ErrNotRegistered = errors.New("fido: none of the connected YubiKeys is registered with this store")
	// ErrNoNewDevice is returned by Enroll when every connected authenticator
	// already holds one of the store's credentials.
	ErrNoNewDevice = errors.New("fido: no unregistered YubiKey connected (plug in the new one; the registered key can stay plugged in)")
	// ErrSeveralNewDevices is returned by Enroll when more than one connected
	// authenticator could be the new key.
	ErrSeveralNewDevices = errors.New("fido: more than one unregistered YubiKey connected; leave only the new one plugged in")
	// ErrUncheckable is returned when no connected authenticator is known to
	// hold a store credential and several of them refused the silent check, so
	// there is no telling which one to touch.
	ErrUncheckable = errors.New("fido: several connected security keys can't be checked without a touch")
)

// devState is what a silent check (no touch) found on one connected
// authenticator: the index of a store credential it holds (match), -1 if it
// holds none, or err if the check itself failed (an authenticator that refuses
// silent checks), in which case match is meaningless.
type devState struct {
	path  string
	match int
	err   error
}

// pickAssertDevice chooses the authenticator to touch for an assertion. A
// device known to hold a credential wins (match is that credential). Failing
// that, a single device whose silent check failed is tried with the whole
// allow list (match -1). Otherwise no connected device can answer.
func pickAssertDevice(states []devState) (path string, match int, err error) {
	if len(states) == 0 {
		return "", -1, ErrNoDevice
	}
	var unknown []devState
	for _, s := range states {
		if s.err != nil {
			unknown = append(unknown, s)
			continue
		}
		if s.match >= 0 {
			return s.path, s.match, nil
		}
	}
	switch len(unknown) {
	case 0:
		return "", -1, ErrNotRegistered
	case 1:
		return unknown[0].path, -1, nil
	default:
		return "", -1, fmt.Errorf("%w (%d keys; first error: %v)", ErrUncheckable, len(unknown), unknown[0].err)
	}
}

// pickEnrollDevice chooses the authenticator to create a new credential on:
// the one connected device that holds none of the store's credentials
// (checked=true). A single device whose silent check failed is accepted when
// there is no clear candidate (checked=false); the exclude list passed to the
// authenticator then has to stop it from enrolling twice.
func pickEnrollDevice(states []devState) (path string, checked bool, err error) {
	if len(states) == 0 {
		return "", false, ErrNoDevice
	}
	var fresh, unknown []string
	for _, s := range states {
		switch {
		case s.err != nil:
			unknown = append(unknown, s.path)
		case s.match < 0:
			fresh = append(fresh, s.path)
		}
	}
	switch {
	case len(fresh) == 1:
		return fresh[0], true, nil
	case len(fresh) > 1:
		return "", false, ErrSeveralNewDevices
	case len(unknown) == 1:
		return unknown[0], false, nil
	case len(unknown) > 1:
		return "", false, ErrSeveralNewDevices
	default:
		return "", false, ErrNoNewDevice
	}
}

// excludeList is the exclude list to hand the authenticator when enrolling:
// all of exclude, unless that is more than it accepts (limit; 0 = unknown). A
// device the silent check confirmed holds none of them needs no exclude list
// (nil); one that couldn't be checked can't be enrolled safely.
func excludeList(exclude [][]byte, checked bool, limit int) ([][]byte, error) {
	if limit <= 0 || len(exclude) <= limit {
		return exclude, nil
	}
	if checked {
		return nil, nil
	}
	return nil, fmt.Errorf("fido: this security key can't be checked without a touch and accepts only %d of the store's %d credentials to exclude", limit, len(exclude))
}

// supportsHMACSecretMC reports whether an authenticator's extension list
// includes hmac-secret-mc.
func supportsHMACSecretMC(extensions []string) bool {
	for _, e := range extensions {
		if e == "hmac-secret-mc" {
			return true
		}
	}
	return false
}

// flagUV is the authenticator-data flag set when user verification was done.
const flagUV = 0x04

// mcOutputUsable reports whether an hmac-secret-mc output from makeCredential
// can stand in for a later touch-only assertion: it must be present and a
// single-salt output, and the authenticator must not have performed user
// verification (with UV it evaluates a different secret than ws's assertions,
// which never verify the user).
func mcOutputUsable(authDataFlags uint8, present bool, length int) bool {
	return present && length == outputLen && authDataFlags&flagUV == 0
}
