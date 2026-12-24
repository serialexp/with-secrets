# Local build, test and install. Releases are built by .github/workflows/publish.yml.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Where `just install` puts the binary; same default and override as install.sh.
install_dir := env("WS_INSTALL_DIR", home_directory() / ".local/bin")

# dev-<commit>, plus -dirty when the tree has uncommitted changes.
version := "dev-" + `git rev-parse --short HEAD` + `[ -z "$(git status --porcelain)" ] || echo -dirty`

ldflags := "-s -w -X main.version=" + version

# List recipes.
default:
    @just --list

# Run tests (with the race detector), go vet and a gofmt check.
test:
    go test -race ./...
    go vet ./...
    @unformatted="$(gofmt -l .)"; if [ -n "$unformatted" ]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi

# Build bin/ws.
build:
    go build -trimpath -ldflags "{{ldflags}}" -o bin/ws ./cmd/ws

# Copy then rename: overwriting a binary in place on macOS can get it killed for
# a stale code signature, and a rename never leaves a half-written file.

# Build and install to install_dir, keeping the previous binary as ws.prev.
install: build
    @mkdir -p "{{install_dir}}"
    @if [ -e "{{install_dir}}/ws" ]; then cp -p "{{install_dir}}/ws" "{{install_dir}}/ws.prev"; fi
    @cp bin/ws "{{install_dir}}/.ws.tmp"
    @chmod 0755 "{{install_dir}}/.ws.tmp"
    @mv -f "{{install_dir}}/.ws.tmp" "{{install_dir}}/ws"
    @echo "installed {{install_dir}}/ws: $("{{install_dir}}/ws" version)"
