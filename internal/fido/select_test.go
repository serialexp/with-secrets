package fido

import (
	"errors"
	"testing"
)

var errProbe = errors.New("silent check unsupported")

func TestPickAssertDevice(t *testing.T) {
	cases := []struct {
		name      string
		states    []devState
		wantPath  string
		wantMatch int
		wantErr   error
	}{
		{"nothing connected", nil, "", -1, ErrNoDevice},
		{"one registered", []devState{{"a", 0, nil}}, "a", 0, nil},
		{"registered second key", []devState{{"a", 1, nil}}, "a", 1, nil},
		{"unregistered only", []devState{{"a", -1, nil}}, "", -1, ErrNotRegistered},
		{"new and registered plugged in", []devState{{"new", -1, nil}, {"old", 0, nil}}, "old", 0, nil},
		{"two registered: first wins", []devState{{"a", 1, nil}, {"b", 0, nil}}, "a", 1, nil},
		{"known beats unknown", []devState{{"u", -1, errProbe}, {"k", 0, nil}}, "k", 0, nil},
		{"single unknown is tried", []devState{{"u", -1, errProbe}, {"n", -1, nil}}, "u", -1, nil},
		{"several unknown", []devState{{"u", -1, errProbe}, {"v", -1, errProbe}}, "", -1, ErrUncheckable},
		{"several unknown, one known", []devState{{"u", -1, errProbe}, {"v", -1, errProbe}, {"k", 2, nil}}, "k", 2, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path, match, err := pickAssertDevice(c.states)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("err = %v, want %v", err, c.wantErr)
			}
			if path != c.wantPath || match != c.wantMatch {
				t.Errorf("got (%q, %d), want (%q, %d)", path, match, c.wantPath, c.wantMatch)
			}
		})
	}
}

func TestPickEnrollDevice(t *testing.T) {
	cases := []struct {
		name        string
		states      []devState
		wantPath    string
		wantChecked bool
		wantErr     error
	}{
		{"nothing connected", nil, "", false, ErrNoDevice},
		{"single fresh key (init)", []devState{{"a", -1, nil}}, "a", true, nil},
		{"registered key only", []devState{{"old", 0, nil}}, "", false, ErrNoNewDevice},
		{"old and new plugged in", []devState{{"old", 0, nil}, {"new", -1, nil}}, "new", true, nil},
		{"two fresh keys", []devState{{"a", -1, nil}, {"b", -1, nil}, {"old", 0, nil}}, "", false, ErrSeveralNewDevices},
		{"unknown next to registered", []devState{{"old", 0, nil}, {"u", -1, errProbe}}, "u", false, nil},
		{"fresh beats unknown", []devState{{"u", -1, errProbe}, {"n", -1, nil}}, "n", true, nil},
		{"two unknown", []devState{{"u", -1, errProbe}, {"v", -1, errProbe}}, "", false, ErrSeveralNewDevices},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path, checked, err := pickEnrollDevice(c.states)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("err = %v, want %v", err, c.wantErr)
			}
			if path != c.wantPath || checked != c.wantChecked {
				t.Errorf("got (%q, %v), want (%q, %v)", path, checked, c.wantPath, c.wantChecked)
			}
		})
	}
}

func TestExcludeList(t *testing.T) {
	three := [][]byte{{1}, {2}, {3}}
	cases := []struct {
		name    string
		checked bool
		limit   int
		wantLen int
		wantErr bool
	}{
		{"limit unknown", false, 0, 3, false},
		{"fits", false, 8, 3, false},
		{"exactly fits", false, 3, 3, false},
		{"too many, device checked", true, 2, 0, false},
		{"too many, device unchecked", false, 2, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := excludeList(three, c.checked, c.limit)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if len(got) != c.wantLen {
				t.Errorf("len = %d, want %d", len(got), c.wantLen)
			}
		})
	}
}

func TestSupportsHMACSecretMC(t *testing.T) {
	cases := []struct {
		exts []string
		want bool
	}{
		{nil, false},
		{[]string{"credProtect", "hmac-secret"}, false},
		{[]string{"hmac-secret", "hmac-secret-mc"}, true},
		{[]string{"hmac-secret-mcx"}, false},
	}
	for _, c := range cases {
		if got := supportsHMACSecretMC(c.exts); got != c.want {
			t.Errorf("supportsHMACSecretMC(%v) = %v, want %v", c.exts, got, c.want)
		}
	}
}

func TestMCOutputUsable(t *testing.T) {
	const up = 0x01
	cases := []struct {
		name    string
		flags   uint8
		present bool
		length  int
		want    bool
	}{
		{"touch only", up, true, 32, true},
		{"user verified", up | flagUV, true, 32, false},
		{"missing", up, false, 0, false},
		{"two-salt output", up, true, 64, false},
		{"short", up, true, 16, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := mcOutputUsable(c.flags, c.present, c.length); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
