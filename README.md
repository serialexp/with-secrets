# with-secrets

Local development secrets, encrypted at rest behind **two required factors**:

1. **What you know** — a passphrase, stretched with Argon2id.
2. **What you have** — a YubiKey FIDO2 `hmac-secret` touch.

Nothing on disk is decryptable until you type the passphrase *and* touch the key.
A dormant or automated compromise sees only ciphertext; a leaked passphrase is
useless without the physical key present and pressed.

## How it works

```
passKey     = Argon2id(passphrase, salt)                   # what you know
hmacOut     = YubiKey hmac-secret(slot.credID, hmacSalt)   # what you have (touch)
kek         = HKDF-SHA256(ikm = hmacOut)
hardwareKey = XChaCha20-Poly1305-Open(kek, slot.wrapped)   # random, shared by all keys
masterKey   = HKDF-SHA256(ikm = hardwareKey, salt = passKey) # both required
ciphertext  = XChaCha20-Poly1305(masterKey, secrets-json)
```

Several YubiKeys can be registered with one store (a main key and spares). The
store has one random **hardware key**; each registered YubiKey has a slot in the
header holding that hardware key wrapped (encrypted) under the YubiKey's own
hmac-secret output. A touch on any registered key unwraps it, and the passphrase
is still needed on top. See [Several YubiKeys](#several-yubikeys).

The store is a single encrypted file. Its header (Argon2 params, salt, hmac salt,
the key slots, nonce) is authenticated as AEAD additional data, so it can't be
altered without failing decryption. The header carries a `version` byte for
format changes; the current format is version 2 (older stores are upgraded with
`ws migrate`).

The FIDO2 credentials are **non-resident**: the keys store nothing, using zero
on-key slots and leaving your passkey lists untouched. The credential ids (not
secret) live in the store header.

## Threat model

Defends against: stolen disk/backup, offline brute force (Argon2id + a real
passphrase), and automated/remote malware that lacks the physical key.

Does **not** defend against: an attacker already running as you who is actively
listening at the moment you type the passphrase and touch the key. No local
software scheme does once code executes as you.

Secret and scope **names** are stored in cleartext (only values are encrypted),
so anyone with the store file can enumerate them. This is deliberate — it lets
`list`/`scopes` work without a touch — and leaks nothing beyond what the
committed `.secrets` manifests already show.

## Usage

```sh
ws init [LABEL]         # create the store (passphrase + 2 touches; label default: primary)
ws rotate               # change the passphrase (old passphrase + 1 touch)
ws key list             # list registered YubiKeys (no touch)
ws key add LABEL        # register another YubiKey
ws key rm LABEL         # unregister a YubiKey (asks whether to re-key too)
ws key rekey            # new hardware key, one touch per registered YubiKey
ws migrate [LABEL]      # upgrade a version 1 store to the current format
ws set  AWS_SECRET      # store a secret in the current project scope
ws -g set GITHUB_TOKEN  # store a global secret
ws list                 # list current scope + global names (no touch; alias: ls)
ws -g list              # list global names only (no touch)
ws scopes               # list all scope names (no touch)
ws rm   AWS_SECRET      # remove a secret from the current scope
ws -g rm GITHUB_TOKEN   # remove a global secret
ws get  AWS_SECRET | pbcopy   # print one value to stdout (touch; alias: show)
ws request              # mint a one-time key to receive secrets from a coworker
ws send --to TOKEN      # encrypt this repo's secrets to a coworker's token
ws receive blob.wsx     # decrypt a received blob into your own store
ws session              # unlock once, then set/rm/list many
ws run -- pnpm run dev  # inject the nearest .secrets, then run the command
ws pnpm run dev         # shorthand for the above
```

The binary is `ws`; the module and project are named `with-secrets`.

### Listing without decryption

`list` and `scopes` read a **cleartext name index** stored in the envelope, so
they need no passphrase or touch — only secret *values* are encrypted. Listing
inside a scope shows that scope's names plus the global names that still apply
there (a global name shadowed by a scoped one of the same name is omitted, since
the scoped value wins). The index is authenticated alongside the header, so it
can't be silently altered without failing the next decrypt.

### Revealing a value

`ws get NAME` decrypts a single secret (passphrase + touch, scoped lookup with
global fallback like `run`) and writes the **raw value to stdout with no trailing
newline**, so it pipes cleanly: `ws get AWS_SECRET | pbcopy`. Use `-g` to read a
global directly.

This is the only command that surfaces plaintext, and `ws` never protected the
value from a holder of both factors anyway (`ws run -- printenv NAME` would do
it). What `get` adds is hygiene: it **refuses to print to a terminal** unless you
pass `-f`/`--force`, so a stray `ws get NAME` doesn't dump a secret into your
scrollback, `ps`, or a shared session recording. Pipe it, or force it knowingly.

### Scopes

Secrets are either **global** or **scoped to a project**. A project's scope is
declared in its `.secrets` manifest; walking up from the working directory finds
the nearest one. A scoped lookup falls back to global, so shared secrets live in
one place while project-specific ones stay tied to the project.

`set NAME` (no `-g`) stores under the current scope. If no `.secrets` exists in
the working directory or any parent, it offers — **before** asking for the
passphrase or a touch — to create one, prompting for a scope name (default: the
directory name). On success it also records the `NAME` → store-key mapping in
that `.secrets`, so the very next `with-secrets run` already knows to inject it.

`-g` targets global for `set`, `rm`, and `list`.

#### Inheriting a parent scope

Resolution is normally flat — the nearest `.secrets` and then global. In a
monorepo where most secrets are common but a few are app-specific, a child
manifest can **explicitly** opt into a parent's scope with a `# @extends <ref>`
directive. `<ref>` points at the directory holding the parent `.secrets`,
resolved relative to the child manifest's own directory:

```
mleap/.secrets                     # @scope mleap        + common ENV mappings
mleap/apps/service-core/.secrets   # @scope service-core
                                   # @extends ../..      + unique mappings
```

`ws run`/`ws get`/`ws list` inside `service-core` then see the **union** of both
manifests' entries, resolving each value most-specific-first:
`service-core` scope → `mleap` scope → global. A child entry shadows a parent
one of the same name. Chains can be several levels deep (each link adds its own
`@extends`); cycles and missing parents are errors.

Inheritance is deliberately explicit — a stray ancestor `.secrets` never injects
its secrets on its own. It's read-only, too: `set`/`rm` always target the
nearest scope, so you populate a common secret by running `ws set` from the
parent directory.

### Importing from `.env`

`ws import [DIR]` migrates existing plaintext `.env` files into the store:

1. Recursively finds `.env` / `.env.*` files under `DIR` (default CWD), skipping
   noise directories (VCS dirs, `node_modules`, `vendor`, `.pnpm-store`,
   framework/build output like `.next`/`.turbo`/`.cache`, and `.claude`
   worktrees), template files (`*.example`, `*.sample`, `*.template`, `*.dist`),
   and its own `.bak` backups. Pass `--all` to disable every auto-ignore and scan
   the tree verbatim. A scan progress line shows the current directory.
2. If the results span several files/directories it warns first — they'll all land
   in one scope, so you may prefer running `ws import` inside each project. It also
   flags any name that carries **conflicting values** across files (values shown
   masked), since those can't coexist in one scope.
3. Shows an interactive checklist of every variable (secret-looking ones
   pre-checked). Toggle with space, `a` for all, Enter to confirm, `q` to cancel.
4. Imports the selected values into the current scope (creating a `.secrets` if
   needed) with one passphrase + one touch, and records the env-var mappings.
5. Rewrites each `.env` with the imported lines removed (other lines kept
   verbatim), writing a `.env.bak` first and offering to delete a now-empty file.

> The `.env.bak` backups still contain the plaintext secrets. `ws` prints their
> paths and leaves them in place as a brief safety net — delete them once you've
> confirmed the store works.

### Handing secrets to a coworker

When a coworker needs a repo's secrets, `ws` moves them across an insecure
channel (Slack, email) without either party ever handling a plaintext file, and
with **forward secrecy**: the exchange keypair is thrown away after a single use,
so a blob that leaks later can't be opened by anyone — not even the recipient.

```
# Receiver, on their machine:
ws request
#  -> prints a one-time token (wsx1-…) and a fingerprint like ABLE-QK
#     (valid 15 minutes)

# Sender, in the repo whose .secrets they want to share:
ws send --to wsx1-…
#  -> shows the token's fingerprint (confirm it matches what the receiver reads
#     aloud) and prints your own sender fingerprint, then writes <scope>.wsx

# Receiver, in the target repo:
ws receive <scope>.wsx
#  -> shows the sender's fingerprint (confirm it's really them), then lands the
#     secrets into their own store and destroys the one-time key
```

How it works and why it's safe:

- **Two throwaway keys (confidentiality + forward secrecy).** The sender encrypts
  with a fresh ephemeral key per blob (standard sealed-box); the *receiver's* key
  is also one-time — `ws request` mints it, `ws receive` uses it once and deletes
  it. Once the exchange is done the private key is gone, so the blob is
  permanently undecryptable.
- **15-minute window.** A pending key expires 15 minutes after `ws request`
  (you're meant to be doing this together). `receive` refuses an expired key.
- **Receiver fingerprint check.** The token is the receiver's public key; both
  sides derive the same short fingerprint from it. Comparing it aloud ("does yours
  start with ABLE?") catches a *token* swapped in transit — an attacker who
  substitutes their own token would otherwise get the secrets encrypted to them.
- **Sender signature (authenticity + non-repudiation).** Each blob is signed with
  the sender's *persistent* Ed25519 identity (generated at `ws init`, stored
  encrypted). `receive` verifies the signature and shows the sender's fingerprint
  for the receiver to confirm — because anyone who sees the public token can craft
  a blob to it, this reverse-direction check is what proves the blob really came
  from your coworker and not an impostor on the channel who poisoned the values.
  The signing key is persistent but confidentiality doesn't depend on it: it
  can't decrypt anything, so forward secrecy is unaffected.
- **`send` shares the repo's full `.secrets` set.** Secrets that only resolve via
  the global fallback are offered in a checklist (opt-in); local ones are always
  included. The `.secrets` name→store-key mappings ride along, so the receiver's
  `ws run` works immediately.
- **`receive` lands secrets in the receiver's own two-factor store** (one
  passphrase + one touch). Local-origin secrets go to the current scope
  (creating a `.secrets` if needed); global-origin ones go to their global bucket
  after a checklist. If an incoming name collides with one they already have, a
  checklist lets them pick which to overwrite, showing `abc…z`-style previews of
  each value so they can tell them apart.

Both parties need an initialized store (`ws init`). Only `ws request` works
without one — it's just a key, not a secret.

> During the 15-minute window the receiver's throwaway **private** key sits on
> their disk (mode 0600) so `receive` can find it. That's the one exposure: an
> attacker who reads that file *and* intercepts the blob within the window could
> open it. It's a deliberate trade for a zero-setup receiver, kept small by the
> short window and the key's destruction on first `receive`. Run `ws request`
> only when you're about to do the handoff, not ahead of time.

### Sessions

Setting many secrets one-by-one means re-typing the passphrase each time. A
session caches only the passphrase-derived key in memory for the life of the
process; the passphrase is entered once, but **every change still requires a
YubiKey touch**:

```
$ ws session
Passphrase: ********************
Unlocking…
Unlocked. Passphrase cached until you exit; each change needs a touch.
Commands: set NAME | rm NAME | list | help | quit  (Ctrl-D to exit)
ws> set AWS_SECRET
Value for AWS_SECRET: ******            # touch YubiKey
Stored AWS_SECRET
ws> quit
```

No master key or plaintext is held between commands — each operation
re-derives from the cached passphrase key plus a fresh touch, so the only thing
lingering in memory is one of the two factors, useless on its own. The cache
dies when the process exits; there is no background daemon or socket.

### Changing the passphrase

`ws rotate` changes the store's passphrase — handy when it follows a password
that expires on a schedule:

```
$ ws rotate
Current passphrase: ********************
Touch your YubiKey…
New passphrase: ********************
Confirm passphrase: ********************
Re-encrypting…
Passphrase changed. Any open `ws session` must be restarted.
```

It takes the current passphrase and a single touch on any registered YubiKey.
The store gets a fresh Argon2id salt (and the current default Argon2id cost, so
older stores pick up stronger settings) and is re-encrypted under the new master
key. The YubiKey side is left alone: the hardware key and every key slot stay
as they are, so no second touch is needed and nothing changes on any key.
Rotation only proceeds once that touch and the current passphrase have opened
the existing store, and the new file is checked to open with the new passphrase
before it replaces the old one. Choosing the same passphrase again is refused.

Only the live store changes. Copies of the old file — Time Machine, other
backups — still open with the old passphrase plus a YubiKey registered at the
time.

A `ws session` started before a rotation still holds the old passphrase key; its
next change fails with a message telling you to start a new session.

### Several YubiKeys

Register a spare so a lost or broken YubiKey doesn't lock you out, or to move
to a new key. Both keys can stay plugged in throughout:

```
$ ws key add backup
First unlock the store with your existing YubiKey; then the new one is registered.
Passphrase: ********************
Touch your existing YubiKey "primary"…
Registering the new YubiKey — touch it (1/2)…
Deriving its key — touch the new YubiKey again (2/2)…
Registered YubiKey "backup". Any registered key, with your passphrase, now unlocks the store.
```

Keys that support the CTAP 2.2 `hmac-secret-mc` extension are registered with a
single touch: the touch that creates the credential also returns the key's
secret. Other keys need the second touch shown above. If a key advertises the
extension but fails to use it, `ws` falls back to the two touches.

Before each touch, `ws` checks silently (no touch, no blinking) which plugged-in
key holds a credential for the store, so with several keys plugged in it tells
you which one to touch. When enrolling, it picks the one plugged-in key that
isn't registered yet; if there is none, or more than one, it asks you to plug in
or unplug a key and tries again. A security key that doesn't support the silent
check is used only when it's the sole candidate; if it turns out to be
registered already, it refuses at the touch and nothing changes.

A store holds up to 8 keys (the most a YubiKey accepts in one request).
`ws key list` shows the registered labels without a passphrase or touch.

To retire a key, `ws key rm LABEL`. It drops the key's slot and then asks
whether to **re-key** as well (or pass `--rekey` / `--no-rekey`):

- Re-key (needs a touch on every remaining key, now): the store gets a new
  random hardware key, wrapped for each remaining YubiKey. The removed key can't
  open the store from then on, even together with your passphrase and an old
  copy of the file (that old copy itself still opens, with the secrets it held
  back then).
- No re-key (use this when the remaining keys aren't all at hand): the removed
  key can no longer unlock the store file as it is now. But the hardware key is
  unchanged, so the removed key, plus your passphrase, plus an old copy of the
  file, would still reveal it. The store is marked as needing a re-key: every
  command that asks for your passphrase reminds you, and `ws key list` shows
  it, until you run `ws key rekey` with all registered keys plugged in.

Removing the last registered key is refused. Every key operation opens the
store first and checks the new file opens before it replaces the old one.

### Upgrading an old store

Stores created before multi-key support use format version 1 (one YubiKey,
no slots). Every command refuses them with a pointer to `ws migrate`, which
upgrades the store in place with your passphrase and one touch. Your
passphrase and YubiKey stay the same; the key is registered as `primary` (or
the label you give). The old file is kept next to the store, with `.v1.bak`
added to its name; delete it once you've checked the upgraded store works.

### Concurrent commands

Every change is read → decrypt → modify → save. Saving is compare-and-swap: under
an exclusive lock (`store.wsec.lock`, next to the store) the file must still be
exactly what the command read, or nothing is written and the command asks you
to re-run it. So two `ws` commands in different terminals can't silently
overwrite each other — and a `set` racing a `rotate` can't quietly restore the
old passphrase. The lock is held only for that check and the atomic rename,
never while a prompt waits for you, so a forgotten `ws set` in another tab
blocks nothing.

### The `.secrets` manifest

A per-project file naming which secrets to inject and which scope they belong to.
It names secrets, never values, so it's safe to commit.

```
# .secrets
# @scope acme-api                       # scope name (defaults to the file's dir)
# @extends ../..                        # optional: inherit a parent scope's entries
AWS_SECRET_ACCESS_KEY=aws/prod/secret   # ENV_VAR=store-key
DATABASE_URL                            # shorthand: env var == store key
```

`ws run` walks up for the nearest `.secrets`, reads its scope, and resolves each
entry against that scope with global fallback. With `@extends` it follows the
chain of parent manifests too, injecting the union of their entries and
resolving most-specific-first (see [Inheriting a parent scope](#inheriting-a-parent-scope)).

Store location: `$WITH_SECRETS_STORE`, else
`$XDG_DATA_HOME/with-secrets/store.wsec` (default `~/.local/share/...`), mode 0600.
A `store.wsec.lock` file beside it coordinates concurrent writers (it holds no
data and is left in place).

## Install

Prebuilt binaries are published to GitHub Releases for **macOS arm64 (Apple
Silicon)**. The install script downloads the latest release, verifies its
checksum, and (asking first) installs the `libfido2` runtime dependency via
Homebrew:

```sh
curl -fsSL https://raw.githubusercontent.com/serialexp/with-secrets/main/install.sh | bash
```

Overrides: `WS_VERSION` (a release tag, default `latest`), `WS_INSTALL_DIR`
(default `~/.local/bin`), `WS_ASSUME_YES=1` (install deps without prompting),
`WS_SKIP_DEPS=1` (leave Homebrew/libfido2 alone). The binary **dynamically
links** libfido2, so it must be present at runtime — the script handles that on
a fresh machine.

Other platforms: build from source (below).

## Build

Requires Go 1.25+ and `libfido2` 1.17+ (`brew install libfido2`). cgo is used to talk
to the audited libfido2 directly — no third-party FIDO binding.

```sh
just test       # go test -race, go vet, gofmt check
just build      # bin/ws, version dev-<commit>[-dirty]
just install    # build and install to ~/.local/bin/ws (old one kept as ws.prev)
```

`just install` honours `WS_INSTALL_DIR` like the install script. Without `just`:
`go build -o bin/ws ./cmd/ws`.

Releases are automated with [just-release](https://github.com/serialexp/just-release)
and driven by conventional commits:

- `.github/workflows/release.yml` runs on every push to `main` and opens/updates
  a **release PR** that bumps the version and updates `CHANGELOG.md`.
- Merging that PR lands a `release: X.Y.Z` commit, which triggers
  `.github/workflows/publish.yml`: it builds the binary on a native Apple Silicon
  runner (libfido2 from Homebrew), uploads it as a workflow artifact, then runs
  just-release to create the `vX.Y.Z` GitHub Release and attach the binary plus
  its `.sha256`. `ws version` prints the version baked in at build time.
