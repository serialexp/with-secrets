// Command ws (with-secrets) stores development secrets encrypted at rest behind
// two required factors — a passphrase (Argon2id) and a YubiKey FIDO2 hmac-secret
// touch — and injects them into a child process's environment on demand.
//
// Secrets are either global or scoped to a project. A project's scope is declared
// in its .secrets manifest (see package manifest); walking up from the working
// directory finds the nearest one. Scoped lookups fall back to global.
//
// Usage:
//
//	ws init [LABEL]         create the store (passphrase + 2 touches)
//	ws rotate               change the passphrase (old passphrase + 1 touch)
//	ws key list             list registered YubiKeys (no touch)
//	ws key add LABEL        register another YubiKey
//	ws key rm LABEL         unregister a YubiKey (optionally re-keying)
//	ws key rekey            fresh hardware key, a touch on every YubiKey
//	ws migrate [LABEL]      upgrade a version 1 store to the current format
//	ws set  NAME            store a secret in the current scope
//	ws -g set NAME          store a global secret
//	ws rm   NAME            remove a secret from the current scope
//	ws -g rm NAME           remove a global secret
//	ws list                 list secret names (current scope + global; alias: ls)
//	ws -g list              list global secret names only
//	ws scopes               list all scope names
//	ws import [DIR]         migrate .env secrets into the store (interactive)
//	ws request             mint a one-time key to receive secrets from someone
//	ws send --to TOKEN     encrypt this repo's secrets to a recipient token
//	ws receive BLOB        decrypt a received blob into your own store
//	ws session              unlock once, then set/rm/list many
//	ws run -- CMD [ARGS]    inject the nearest .secrets, run CMD
//	ws CMD [ARGS]           shorthand for `run -- CMD [ARGS]`
//
// Listing (list, scopes) reads a cleartext name index in the envelope and needs
// no passphrase or touch; only secret values are encrypted.
package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/term"

	"with-secrets/internal/fido"
	"with-secrets/internal/manifest"
	"with-secrets/internal/store"
)

// version is the build version, overridden at release time via
// -ldflags "-X main.version=<tag>". It stays "dev" for local builds.
var version = "dev"

func main() {
	args := os.Args[1:]

	// Global flags may precede the subcommand: `with-secrets -g set NAME`.
	global := false
	for len(args) > 0 {
		switch args[0] {
		case "-g", "--global":
			global = true
			args = args[1:]
			continue
		case "-h", "--help", "help":
			usage(os.Stdout)
			return
		case "-v", "--version", "version":
			fmt.Printf("%s %s\n", progName(), version)
			return
		}
		break
	}

	if len(args) == 0 {
		usage(os.Stderr)
		os.Exit(2)
	}
	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(rest)
	case "rotate":
		err = cmdRotate(rest)
	case "key":
		err = cmdKey(rest)
	case "migrate":
		err = cmdMigrate(rest)
	case "set":
		err = cmdSet(global, rest)
	case "rm":
		err = cmdRm(global, rest)
	case "get", "show":
		err = cmdGet(global, rest)
	case "list", "ls":
		err = cmdList(global, rest)
	case "scopes":
		err = cmdScopes(rest)
	case "import":
		err = cmdImport(global, rest)
	case "request":
		err = cmdRequest(rest)
	case "send":
		err = cmdSend(rest)
	case "receive":
		err = cmdReceive(rest)
	case "session":
		err = cmdSession(global, rest)
	case "run":
		err = cmdRun(rest)
	default:
		// Shorthand: `with-secrets pnpm run dev` == `with-secrets run -- pnpm run dev`.
		err = cmdRun(append([]string{"--"}, args...))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "with-secrets: %v\n", err)
		os.Exit(1)
	}
}

// progName is the name the binary was invoked as, so help matches how you call
// it (`ws` or the full `with-secrets`).
func progName() string { return filepath.Base(os.Args[0]) }

func usage(w io.Writer) {
	p := progName()
	fmt.Fprintf(w, `with-secrets — local secrets behind a passphrase + YubiKey touch

  %[1]s init [LABEL]         create the store (YubiKey label default: primary)
  %[1]s rotate               change the store passphrase (one touch)
  %[1]s key list             list registered YubiKeys (no touch)
  %[1]s key add LABEL        register another YubiKey (any one then unlocks)
  %[1]s key rm LABEL [--rekey|--no-rekey]
                            unregister a YubiKey
  %[1]s key rekey            fresh hardware key (touch every registered YubiKey)
  %[1]s migrate [LABEL]      upgrade a version 1 store to the current format
  %[1]s set  NAME            store a secret in the current project scope
  %[1]s -g set NAME          store a global secret
  %[1]s rm   NAME            remove a secret from the current scope
  %[1]s -g rm NAME           remove a global secret
  %[1]s get  NAME            print one secret's value to stdout (touch; alias: show)
  %[1]s list                 list current scope + global names (no touch; alias: ls)
  %[1]s -g list              list global names only (no touch)
  %[1]s scopes               list all scope names (no touch)
  %[1]s import [DIR] [--all] scan .env files, pick secrets, import + strip them
                            (--all: no dir/template auto-ignores)
  %[1]s request             mint a one-time key to receive secrets from someone
  %[1]s send --to TOKEN [DIR] encrypt this repo's secrets to a recipient token
  %[1]s receive BLOB [DIR]   decrypt a received blob into your own store
  %[1]s session              unlock once, then set/rm/list many (touch per change)
  %[1]s run -- CMD [ARGS]    inject the nearest .secrets, then run CMD
  %[1]s CMD [ARGS]           shorthand for the above

A project's scope is declared in its .secrets file. Setting a scoped secret in a
directory with no .secrets offers to create one; the env-var mapping is recorded
there automatically.

Store location: $WITH_SECRETS_STORE or $XDG_DATA_HOME/with-secrets/store.wsec
`, p)
}

// --- store location -------------------------------------------------------

func storePath() (string, error) {
	if p := os.Getenv("WITH_SECRETS_STORE"); p != "" {
		return p, nil
	}
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dir, "with-secrets", "store.wsec"), nil
}

// --- scope resolution -----------------------------------------------------

// scopeCtx names where a mutation lands and, for scoped writes, which manifest to
// keep in sync. A global context has global==true, scope=="" and manifestPath=="".
type scopeCtx struct {
	global       bool
	scope        string
	manifestPath string
}

func (c scopeCtx) label() string {
	if c.global {
		return "global"
	}
	return "scope " + c.scope
}

// currentScope resolves the scope for the working directory. See currentScopeFrom.
func currentScope() (scope, manifestPath string, err error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	return currentScopeFrom(wd)
}

// currentScopeFrom walks up from dir for a manifest and returns its scope name and
// path. A manifest with no explicit @scope directive defaults to its own directory
// path. Returns ("", "", nil) when no manifest is found.
func currentScopeFrom(dir string) (scope, manifestPath string, err error) {
	p, err := manifest.FindUp(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	m, err := manifest.Load(p)
	if err != nil {
		return "", "", err
	}
	s := m.Scope
	if s == "" {
		s = filepath.Dir(p)
	}
	return s, p, nil
}

// currentScopes returns the working directory's scope chain, nearest-first
// (following @extends across nested manifests), or nil when there is no manifest.
// Global is not included; the store applies it as the final fallback.
func currentScopes() ([]string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	links, err := manifest.Chain(wd)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return manifest.Scopes(links), nil
}

// resolveWriteContext resolves the write context for the working directory.
func resolveWriteContext(global bool) (scopeCtx, error) {
	if global {
		return scopeCtx{global: true}, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return scopeCtx{}, err
	}
	return resolveWriteContextIn(global, wd)
}

// resolveWriteContextIn determines where a set/session/import write goes, based on
// dir. For global it returns immediately. Otherwise it finds the nearest scope; if
// none exists it offers — before any passphrase or touch — to create a .secrets in
// dir.
func resolveWriteContextIn(global bool, dir string) (scopeCtx, error) {
	if global {
		return scopeCtx{global: true}, nil
	}
	scope, mpath, err := currentScopeFrom(dir)
	if err != nil {
		return scopeCtx{}, err
	}
	if scope != "" {
		return scopeCtx{scope: scope, manifestPath: mpath}, nil
	}

	create, err := promptYesNo(fmt.Sprintf("No .secrets context found. Create one in %s?", dir))
	if err != nil {
		return scopeCtx{}, err
	}
	if !create {
		return scopeCtx{}, errors.New("no context created (use -g to set a global secret)")
	}
	def := filepath.Base(dir)
	name, err := promptLine(fmt.Sprintf("Scope name [%s]: ", def))
	if err != nil {
		return scopeCtx{}, err
	}
	if name == "" {
		name = def
	}
	p, err := manifest.Create(dir, name)
	if err != nil {
		return scopeCtx{}, err
	}
	fmt.Fprintf(os.Stderr, "Created %s (scope %q)\n", p, name)
	return scopeCtx{scope: name, manifestPath: p}, nil
}

// --- crypto helpers -------------------------------------------------------

func randCDH() ([]byte, error) {
	b := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

// touchWithRetry runs a YubiKey operation. If the right authenticator isn't
// connected (see reconnectMessage), it invokes reconnect with the error —
// letting the user plug one in — and retries, instead of failing outright.
// reconnect returns false to give up, in which case that error propagates.
func touchWithRetry[T any](op func() (T, error), reconnect func(error) bool) (T, error) {
	for {
		out, err := op()
		if reconnectMessage(err) == "" {
			return out, err
		}
		if !reconnect(err) {
			return out, err
		}
	}
}

// reconnectMessage says what to plug in (or unplug) after err, or "" when err
// isn't about which authenticators are connected.
func reconnectMessage(err error) string {
	switch {
	case errors.Is(err, fido.ErrNoDevice):
		return "No YubiKey detected. Plug it in"
	case errors.Is(err, fido.ErrNotRegistered):
		return "None of the plugged-in YubiKeys is registered with this store. Plug in a registered one"
	case errors.Is(err, fido.ErrNoNewDevice):
		return "Every plugged-in YubiKey is already registered. Plug in the new one (the others can stay)"
	case errors.Is(err, fido.ErrSeveralNewDevices):
		return "More than one unregistered YubiKey is plugged in. Leave only the new one"
	case errors.Is(err, fido.ErrUncheckable):
		return "Several plugged-in security keys can't be checked without a touch. Unplug the ones not registered with this store"
	}
	return ""
}

// --- commands -------------------------------------------------------------

// cmdInit creates an empty store protected by a new passphrase and one
// YubiKey, registered as LABEL (default "primary"). More keys can be added
// later with `ws key add`.
func cmdInit(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: with-secrets init [LABEL]")
	}
	label := defaultKeyLabel
	if len(args) == 1 {
		label = args[0]
	}
	if !store.ValidLabel(label) {
		return store.ErrBadLabel
	}

	path, err := storePath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("store already exists at %s (refusing to overwrite)", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	pass, err := promptNewPassphrase()
	if err != nil {
		return err
	}
	defer store.Zero(pass)

	h, err := store.NewHeader(store.DefaultParams())
	if err != nil {
		return err
	}
	credID, hmacOut, err := enrollKey(nil, h.HMACSalt)
	if err != nil {
		return err
	}
	defer store.Zero(hmacOut)

	st := store.NewStore()
	if _, err := st.EnsureIdentity(); err != nil {
		return err
	}
	data, err := store.Create(h, pass, label, credID, hmacOut, st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// nil expected: refuse if another init created the store meanwhile.
	if err := commitStore(path, nil, data); err != nil {
		return err
	}
	fmt.Printf("Created empty store at %s, unlocked by your passphrase and YubiKey %q.\n", path, label)
	fmt.Println("Register a spare YubiKey with `ws key add LABEL`.")
	return nil
}

func cmdSet(global bool, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: with-secrets [-g] set NAME")
	}
	name := args[0]
	if !manifest.ValidEnvName(name) {
		return fmt.Errorf("invalid secret name %q: use a valid environment variable name (letters, digits, underscore; not starting with a digit)", name)
	}

	// Resolve (and possibly create) the context before any crypto.
	ctx, err := resolveWriteContext(global)
	if err != nil {
		return err
	}

	st, key, f, err := unlock()
	if err != nil {
		return err
	}
	defer store.Zero(key)

	value, err := readSecret(fmt.Sprintf("Value for %s: ", name))
	if err != nil {
		return err
	}
	defer store.Zero(value)

	st.Set(ctx.scope, name, string(value))
	if err := f.save(key, st); err != nil {
		return err
	}
	if !ctx.global {
		if err := manifest.AddEntry(ctx.manifestPath, name); err != nil {
			return err
		}
	}
	fmt.Printf("Stored %s (%s)\n", name, ctx.label())
	return nil
}

func cmdRm(global bool, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: with-secrets [-g] rm NAME")
	}
	name := args[0]

	scope := ""
	label := "global"
	if !global {
		s, _, err := currentScope()
		if err != nil {
			return err
		}
		if s == "" {
			return errors.New("not inside a .secrets context (use -g to remove a global secret)")
		}
		scope = s
		label = "scope " + s
	}

	st, key, f, err := unlock()
	if err != nil {
		return err
	}
	defer store.Zero(key)

	if !st.Remove(scope, name) {
		return fmt.Errorf("no secret named %q in %s", name, label)
	}
	if err := f.save(key, st); err != nil {
		return err
	}
	fmt.Printf("Removed %s (%s)\n", name, label)
	return nil
}

// parseGetArgs pulls the -f/--force flag out of get's arguments and requires
// exactly one positional NAME.
func parseGetArgs(args []string) (name string, force bool, err error) {
	var positional []string
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) != 1 {
		return "", false, errors.New("usage: with-secrets [-g] get NAME [-f]")
	}
	return positional[0], force, nil
}

// cmdGet decrypts a single secret and writes its raw value to stdout with no
// trailing newline, so it pipes cleanly (`ws get X | pbcopy`). Like `run`, a
// scoped lookup falls back to global; `-g` reads global directly. Requires a
// touch — this is the one command that reveals plaintext. To avoid splattering a
// secret into terminal scrollback, it refuses to write to a TTY unless -f/--force
// is given.
func cmdGet(global bool, args []string) error {
	name, force, err := parseGetArgs(args)
	if err != nil {
		return err
	}

	if term.IsTerminal(int(os.Stdout.Fd())) && !force {
		return errors.New("refusing to print a secret to the terminal; pipe it (e.g. `| pbcopy`) or pass -f to force")
	}

	var scopes []string
	label := "global"
	if !global {
		s, err := currentScopes()
		if err != nil {
			return err
		}
		scopes = s
		if len(scopes) > 0 {
			label = "scope " + scopes[0] + " (or its parents/global)"
		}
	}

	st, key, _, err := unlock()
	if err != nil {
		return err
	}
	defer store.Zero(key)

	val, ok := st.ResolveChain(scopes, name)
	if !ok {
		return fmt.Errorf("no secret named %q in %s", name, label)
	}
	_, err = os.Stdout.WriteString(val)
	return err
}

// cmdList prints secret names without decrypting: it reads the cleartext index,
// so no passphrase or touch is required. Within a scope it walks the @extends
// chain, showing the nearest scope's names, then each parent scope's names (as
// inherited), then the global names that still apply — a name shadowed by a
// nearer scope is omitted, matching what `run`/`get` would resolve.
func cmdList(global bool, _ []string) error {
	f, err := readStore()
	if err != nil {
		return err
	}
	idx := f.idx
	var scopes []string
	if !global {
		scopes, err = currentScopes()
		if err != nil {
			return err
		}
	}
	printNames(os.Stdout, scopes, idx)
	return nil
}

// printNames prints secret names grouped by the scope chain, then [global],
// skipping any name shadowed by a nearer scope. scopes is nearest-first (empty =
// global only). The nearest scope is headed "[scope X]"; parent scopes reached
// via @extends are headed "[inherited from X]". Empty groups are skipped, and
// when nothing matches it says so instead of printing a bare header.
func printNames(w io.Writer, scopes []string, idx store.Index) {
	shadowed := map[string]bool{}
	type group struct {
		header string
		names  []string
	}
	var groups []group
	for i, scope := range scopes {
		if scope == "" {
			continue
		}
		var names []string
		for _, n := range idx.Scopes[scope] {
			if shadowed[n] {
				continue
			}
			shadowed[n] = true
			names = append(names, n)
		}
		if len(names) == 0 {
			continue
		}
		header := "[scope " + scope + "]"
		if i > 0 {
			header = "[inherited from " + scope + "]"
		}
		groups = append(groups, group{header, names})
	}

	var globalNames []string
	for _, n := range idx.Global {
		if !shadowed[n] {
			globalNames = append(globalNames, n)
		}
	}

	if len(groups) == 0 && len(globalNames) == 0 {
		if len(scopes) > 0 {
			fmt.Fprintf(w, "No secrets in scope %q or global.\n", scopes[0])
		} else {
			fmt.Fprintln(w, "No global secrets stored.")
		}
		return
	}
	for _, g := range groups {
		fmt.Fprintln(w, g.header)
		for _, n := range g.names {
			fmt.Fprintln(w, "  "+n)
		}
	}
	if len(globalNames) > 0 {
		fmt.Fprintln(w, "[global]")
		for _, n := range globalNames {
			fmt.Fprintln(w, "  "+n)
		}
	}
}

// cmdScopes lists all scope names in the store (cleartext index; no decryption).
func cmdScopes(_ []string) error {
	f, err := readStore()
	if err != nil {
		return err
	}
	idx := f.idx
	names := idx.ScopeNames()
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "no scopes yet")
		return nil
	}
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}

func cmdRun(args []string) error {
	// Accept an optional leading "--" separating our args from the command.
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("usage: with-secrets run -- CMD [ARGS...]")
	}

	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	links, err := manifest.Chain(wd)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no %s found in %s or any parent directory", manifest.DefaultName, wd)
		}
		return err
	}
	entries := manifest.MergedEntries(links)
	if len(entries) == 0 {
		return fmt.Errorf("%s is empty; nothing to inject", links[0].Path)
	}
	scopes := manifest.Scopes(links)

	st, key, _, err := unlock()
	if err != nil {
		return err
	}
	store.Zero(key)

	// Resolve all entries before touching the environment.
	env := os.Environ()
	var missing []string
	for _, e := range entries {
		val, ok := st.ResolveChain(scopes, e.StoreKey)
		if !ok {
			missing = append(missing, e.StoreKey)
			continue
		}
		env = append(env, e.EnvVar+"="+val)
	}
	if len(missing) > 0 {
		return fmt.Errorf("secrets not found in store: %s (add with `with-secrets set`)", strings.Join(missing, ", "))
	}

	bin, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("command not found: %s", args[0])
	}
	// Replace this process so signals and exit codes pass through cleanly.
	return syscall.Exec(bin, args, env)
}

// cmdSession opens an interactive session: the passphrase is entered once and
// cached in memory for the life of the process, while every mutation still
// requires a YubiKey touch. No master key or plaintext is held between commands.
func cmdSession(global bool, _ []string) error {
	// Resolve (and possibly create) the context before any crypto.
	ctx, err := resolveWriteContext(global)
	if err != nil {
		return err
	}

	f, err := readStore()
	if err != nil {
		return err
	}
	warnRekeyNeeded(f.h)

	pass, err := readSecret("Passphrase: ")
	if err != nil {
		return err
	}
	sk := sessionKey{passKey: store.DerivePassKey(pass, f.h), kdf: f.h}
	store.Zero(pass)
	defer store.Zero(sk.passKey)

	// Validate the passphrase up front (one touch) so a typo is caught before
	// you start entering values.
	fmt.Fprintln(os.Stderr, "Unlocking…")
	if err := sk.verify(f); err != nil {
		return err
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer tty.Close()

	fmt.Fprintf(tty, "Unlocked (%s). Passphrase cached until you exit; each change needs a touch.\n", ctx.label())
	fmt.Fprintln(tty, "Commands: set NAME | rm NAME | list | help | quit  (Ctrl-D to exit)")

	reader := bufio.NewReader(tty)
	for {
		fmt.Fprintf(tty, "%s> ", progName())
		line, err := reader.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(tty)
				return nil
			}
			return err
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var cerr error
		switch fields[0] {
		case "quit", "exit":
			return nil
		case "help":
			fmt.Fprintln(tty, "set NAME | rm NAME | list | help | quit")
		case "list":
			cerr = sessionList(ctx)
		case "set":
			if len(fields) != 2 {
				fmt.Fprintln(tty, "usage: set NAME")
				continue
			}
			cerr = sessionSet(sk, ctx, fields[1])
		case "rm":
			if len(fields) != 2 {
				fmt.Fprintln(tty, "usage: rm NAME")
				continue
			}
			cerr = sessionRm(sk, ctx, fields[1])
		default:
			fmt.Fprintf(tty, "unknown command %q (try: help)\n", fields[0])
		}
		if cerr != nil {
			fmt.Fprintf(tty, "error: %v\n", cerr)
		}
	}
}

func sessionSet(sk sessionKey, ctx scopeCtx, name string) error {
	if !manifest.ValidEnvName(name) {
		return fmt.Errorf("invalid secret name %q", name)
	}
	value, err := readSecret(fmt.Sprintf("Value for %s: ", name))
	if err != nil {
		return err
	}
	defer store.Zero(value)

	f, err := readStore()
	if err != nil {
		return err
	}
	st, key, err := sk.open(f)
	if err != nil {
		return err
	}
	defer store.Zero(key)

	st.Set(ctx.scope, name, string(value))
	if err := f.save(key, st); err != nil {
		return err
	}
	if !ctx.global {
		if err := manifest.AddEntry(ctx.manifestPath, name); err != nil {
			return err
		}
	}
	fmt.Printf("Stored %s (%s)\n", name, ctx.label())
	return nil
}

func sessionRm(sk sessionKey, ctx scopeCtx, name string) error {
	f, err := readStore()
	if err != nil {
		return err
	}
	st, key, err := sk.open(f)
	if err != nil {
		return err
	}
	defer store.Zero(key)

	if !st.Remove(ctx.scope, name) {
		return fmt.Errorf("no secret named %q in %s", name, ctx.label())
	}
	if err := f.save(key, st); err != nil {
		return err
	}
	fmt.Printf("Removed %s (%s)\n", name, ctx.label())
	return nil
}

// sessionList reads the cleartext index — no touch needed to list names.
func sessionList(ctx scopeCtx) error {
	f, err := readStore()
	if err != nil {
		return err
	}
	idx := f.idx
	var scopes []string
	if !ctx.global && ctx.scope != "" {
		scopes = []string{ctx.scope}
	}
	printNames(os.Stdout, scopes, idx)
	return nil
}

// --- io helpers -----------------------------------------------------------

// errInterrupted is returned when the user hits Ctrl-C at a masked prompt.
var errInterrupted = errors.New("interrupted")

// promptLine writes prompt to the controlling terminal and reads a line with
// normal echo, returning it trimmed of surrounding whitespace.
func promptLine(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprint(os.Stderr, prompt)
		s, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil && !errors.Is(e, io.EOF) {
			return "", e
		}
		return strings.TrimSpace(s), nil
	}
	defer tty.Close()

	fmt.Fprint(tty, prompt)
	s, e := bufio.NewReader(tty).ReadString('\n')
	if e != nil && !errors.Is(e, io.EOF) {
		return "", e
	}
	return strings.TrimSpace(s), nil
}

// promptYesNo asks a yes/no question, defaulting to no.
func promptYesNo(prompt string) (bool, error) {
	s, err := promptLine(prompt + " [y/N]: ")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(s) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// promptReconnectKey asks the user to connect the right authenticator after a
// device error (see reconnectMessage), returning true to retry. With no
// controlling terminal to ask on (piped/non-interactive), it returns false so
// the caller fails fast instead of looping forever.
func promptReconnectKey(cause error) bool {
	return promptRetry(reconnectMessage(cause))
}

// promptRetry shows msg and asks whether to retry (Enter) or give up ('q').
func promptRetry(msg string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()

	fmt.Fprintf(tty, "%s, then press Enter to retry, or 'q' to give up: ", msg)
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil {
		// EOF (Ctrl-D) or read error — give up rather than loop.
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "q", "quit", "n", "no":
		return false
	}
	return true
}

// readSecret prompts on and reads a line from the controlling terminal,
// echoing a '*' per character so keystrokes register (and can be counted)
// without revealing the value in scrollback, argv, or on screen.
func readSecret(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		// No controlling tty (e.g. piped stdin): read without echo.
		fmt.Fprint(os.Stderr, prompt)
		return term.ReadPassword(int(os.Stdin.Fd()))
	}
	defer tty.Close()

	fmt.Fprint(tty, prompt)
	b, err := readMasked(tty)
	fmt.Fprintln(tty)
	return b, err
}

// readMasked puts tty in raw mode and reads a line, echoing '*' per character.
func readMasked(tty *os.File) ([]byte, error) {
	fd := int(tty.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer term.Restore(fd, old)

	var m maskState
	b := make([]byte, 1)
	for {
		n, rerr := tty.Read(b)
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return m.buf, nil
			}
			return nil, rerr
		}
		if n == 0 {
			continue
		}
		emit, done, serr := m.step(b[0])
		if serr != nil {
			return nil, serr
		}
		if emit != "" {
			fmt.Fprint(tty, emit)
		}
		if done {
			return m.buf, nil
		}
	}
}

// maskState is the keystroke state machine behind readMasked. It is kept
// separate from any terminal I/O so it can be unit-tested directly.
type maskState struct {
	buf  []byte
	cont int // remaining continuation bytes of an in-progress UTF-8 rune
}

// step consumes one input byte and returns the terminal output to emit, whether
// the line is complete, and any terminal condition (e.g. interrupt). One '*' is
// emitted per rune, not per byte, so multi-byte characters count as one.
func (m *maskState) step(c byte) (emit string, done bool, err error) {
	switch c {
	case '\r', '\n':
		return "", true, nil
	case 3: // Ctrl-C
		return "", false, errInterrupted
	case 8, 127: // Backspace / DEL
		if len(m.buf) == 0 {
			return "", false, nil
		}
		_, size := utf8.DecodeLastRune(m.buf)
		if size < 1 {
			size = 1
		}
		m.buf = m.buf[:len(m.buf)-size]
		m.cont = 0
		return "\b \b", false, nil
	case 21: // Ctrl-U: clear the whole line
		stars := utf8.RuneCount(m.buf)
		m.buf = m.buf[:0]
		m.cont = 0
		return strings.Repeat("\b \b", stars), false, nil
	default:
		if m.cont > 0 { // continuation byte of a multi-byte rune
			m.buf = append(m.buf, c)
			m.cont--
			return "", false, nil
		}
		if c < 0x20 { // ignore other control characters
			return "", false, nil
		}
		m.buf = append(m.buf, c)
		switch {
		case c&0x80 == 0x00:
			m.cont = 0
		case c&0xE0 == 0xC0:
			m.cont = 1
		case c&0xF0 == 0xE0:
			m.cont = 2
		case c&0xF8 == 0xF0:
			m.cont = 3
		default:
			m.cont = 0
		}
		return "*", false, nil
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".with-secrets-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op if rename succeeded

	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// Persist the rename itself: without syncing the directory, a crash right
	// after could bring back the old file (e.g. undo a passphrase rotation).
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%s was replaced but the directory sync failed: %w", path, err)
	}
	return nil
}

// syncDir flushes a directory's entries to stable storage.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
