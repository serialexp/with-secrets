package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"sort"
)

// Store is the decrypted secret store: a set of global secrets plus per-scope
// buckets. A scope lookup falls back to global.
type Store struct {
	Global map[string]string            `json:"global"`
	Scopes map[string]map[string]string `json:"scopes"`
	// SenderPriv is the owner's persistent Ed25519 identity, used to sign secret
	// handoff blobs (`ws send`). It is part of the encrypted payload, so it is
	// protected by the same two factors as the secrets and never appears in the
	// cleartext name index. Absent on stores created before the feature; filled
	// lazily on first send.
	SenderPriv []byte `json:"sender_priv,omitempty"`
}

// NewStore returns an empty store with initialised maps.
func NewStore() *Store {
	return &Store{Global: map[string]string{}, Scopes: map[string]map[string]string{}}
}

// EnsureIdentity generates a persistent Ed25519 signing identity into the store
// if one is not already present. It reports whether a new key was created (so the
// caller knows it must reseal to persist it). Idempotent.
func (s *Store) EnsureIdentity() (created bool, err error) {
	if len(s.SenderPriv) == ed25519.PrivateKeySize {
		return false, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	s.SenderPriv = priv
	return true, nil
}

// Identity returns the store's Ed25519 signing key, or ok=false if none is set.
func (s *Store) Identity() (ed25519.PrivateKey, bool) {
	if len(s.SenderPriv) != ed25519.PrivateKeySize {
		return nil, false
	}
	return ed25519.PrivateKey(s.SenderPriv), true
}

func (s *Store) ensure() {
	if s.Global == nil {
		s.Global = map[string]string{}
	}
	if s.Scopes == nil {
		s.Scopes = map[string]map[string]string{}
	}
}

// SetGlobal stores a global secret.
func (s *Store) SetGlobal(name, value string) {
	s.ensure()
	s.Global[name] = value
}

// Set stores a secret in the given scope (creating the scope if needed). An
// empty scope targets the global bucket.
func (s *Store) Set(scope, name, value string) {
	s.ensure()
	if scope == "" {
		s.Global[name] = value
		return
	}
	if s.Scopes[scope] == nil {
		s.Scopes[scope] = map[string]string{}
	}
	s.Scopes[scope][name] = value
}

// Resolve looks up name in scope, then falls back to global.
func (s *Store) Resolve(scope, name string) (string, bool) {
	return s.ResolveChain([]string{scope}, name)
}

// ResolveChain looks up name across the given scopes in order (most specific
// first), then falls back to global. The first hit wins. Empty scope names are
// skipped, so a single "" scope resolves against global alone.
func (s *Store) ResolveChain(scopes []string, name string) (string, bool) {
	for _, scope := range scopes {
		if scope == "" {
			continue
		}
		if m, ok := s.Scopes[scope]; ok {
			if v, ok := m[name]; ok {
				return v, true
			}
		}
	}
	v, ok := s.Global[name]
	return v, ok
}

// Remove deletes name from scope (empty scope = global). Returns whether it
// existed. Empty scopes are pruned.
func (s *Store) Remove(scope, name string) bool {
	if scope == "" {
		if _, ok := s.Global[name]; ok {
			delete(s.Global, name)
			return true
		}
		return false
	}
	m, ok := s.Scopes[scope]
	if !ok {
		return false
	}
	if _, ok := m[name]; !ok {
		return false
	}
	delete(m, name)
	if len(m) == 0 {
		delete(s.Scopes, scope)
	}
	return true
}

// GlobalNames returns the sorted names of global secrets.
func (s *Store) GlobalNames() []string { return sortedKeys(s.Global) }

// ScopeNames returns the sorted names of secrets in the given scope.
func (s *Store) ScopeNames(scope string) []string { return sortedKeys(s.Scopes[scope]) }

// Index is the cleartext projection of the store's structure: which secret names
// exist globally and per scope, with no values. It is embedded in the envelope
// so names can be listed without decrypting.
type Index struct {
	Global []string            `json:"global"`
	Scopes map[string][]string `json:"scopes"`
}

// Index builds the name index from the current store contents.
func (s *Store) Index() Index {
	idx := Index{Global: s.GlobalNames(), Scopes: map[string][]string{}}
	for scope := range s.Scopes {
		idx.Scopes[scope] = s.ScopeNames(scope)
	}
	return idx
}

// ScopeNames returns the sorted scope names present in the index.
func (i Index) ScopeNames() []string {
	out := make([]string, 0, len(i.Scopes))
	for k := range i.Scopes {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
