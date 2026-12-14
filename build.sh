#!/usr/bin/env bash
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64    Build for one target
  ./build.sh --release               Build and package every supported target

Options:
  --release              Build the amd64/arm64 targets for Linux, macOS and Windows and create a zip for each
  --target OS/ARCH       Build a single target, for example windows/amd64
  --upx                  Compress binaries with UPX (may break on some Linux systems)
  --no-compress          Skip UPX and rely on the Go linker flags only
  --help                 Show this help

Environment variables:
  STREETZ_TARGETS            Comma-separated OS/ARCH list for --release (default: all supported targets)
  STREETZ_BUILD_VERSION      Version embedded in the binary and archive name (default: git describe)
  STREETZ_OUTPUT             Explicit binary path in single-target mode (default: dist/streetz-<os>-<arch>/streetz)
  STREETZ_OUTPUT_DIR         Directory for default binary paths (default: dist)
  STREETZ_PACKAGE_DIR        Directory for release archives (default: STREETZ_OUTPUT_DIR)
  STREETZ_COMPRESS           UPX mode: off (default), auto or required
  STREETZ_UPX_ARGS           Arguments passed to UPX (default: --best --lzma)
  STREETZ_SKIP_FRONTEND      1 = reuse server/webui/dist instead of rebuilding the frontend
  STREETZ_SKIP_NPM_CI        1 = skip "npm ci" while rebuilding the frontend
  STREETZ_GOSUMDB            Go checksum database (default: sum.golang.org)
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
STREETZ_RELEASE="${STREETZ_RELEASE:-0}"
STREETZ_COMPRESS="${STREETZ_COMPRESS:-off}"
STREETZ_PACKAGE="${STREETZ_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      STREETZ_RELEASE=1
      STREETZ_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target needs an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          STREETZ_TARGET_OS="${target_arg%%/*}"
          STREETZ_TARGET_ARCH="${target_arg##*/}"
          STREETZ_TARGETS="$target_arg"
          ;;
        *) die "The target must be OS/ARCH, for example linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      STREETZ_COMPRESS=0
      shift
      ;;
    --upx)
      STREETZ_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "Unknown argument: $1 (see --help)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go was not found (Go 1.26 or newer is required)"

STREETZ_GOSUMDB="${STREETZ_GOSUMDB:-sum.golang.org}"
if [ -z "${STREETZ_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    STREETZ_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    STREETZ_BUILD_VERSION="dev"
  fi
fi
STREETZ_BUILD_VERSION="${STREETZ_BUILD_VERSION#v}"
STREETZ_OUTPUT_DIR="${STREETZ_OUTPUT_DIR:-dist}"
STREETZ_PACKAGE_DIR="${STREETZ_PACKAGE_DIR:-$STREETZ_OUTPUT_DIR}"
STREETZ_UPX_ARGS="${STREETZ_UPX_ARGS:---best --lzma}"

if [ "${STREETZ_RELEASE}" = "1" ]; then
  STREETZ_TARGETS="${STREETZ_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  STREETZ_TARGET_OS="${STREETZ_TARGET_OS:-$(GOSUMDB="$STREETZ_GOSUMDB" go env GOOS)}"
  STREETZ_TARGET_ARCH="${STREETZ_TARGET_ARCH:-$(GOSUMDB="$STREETZ_GOSUMDB" go env GOARCH)}"
  STREETZ_TARGETS="${STREETZ_TARGETS:-${STREETZ_TARGET_OS}/${STREETZ_TARGET_ARCH}}"
fi

if [ "${STREETZ_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "STREETZ_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm was not found (Node.js/npm is required to build the frontend)"
  command -v rsync >/dev/null 2>&1 || die "rsync was not found"
  info "Building the frontend"
  if [ "${STREETZ_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing the frontend into server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$STREETZ_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "STREETZ_COMPRESS must be off, auto or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$STREETZ_COMPRESS" = "required" ]; then
      die "STREETZ_COMPRESS=required but upx was not found"
    fi
    warn "upx was not found, keeping the linker-compressed binary: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$STREETZ_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  if ! upx $upx_args -- "$binary"; then
    if [ "$STREETZ_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format, keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compressed: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="streetz-${STREETZ_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${STREETZ_PACKAGE_DIR}/${package_name}"
  archive="${STREETZ_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "zip is required to create packages"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$STREETZ_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "Invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "Unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="streetz"
  [ "$goos" = "windows" ] && binary_name="streetz.exe"
  if [ -n "${STREETZ_OUTPUT:-}" ] && [ "$STREETZ_RELEASE" != "1" ]; then
    output="$STREETZ_OUTPUT"
  else
    output="${STREETZ_OUTPUT_DIR}/streetz-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${STREETZ_BUILD_VERSION}"
  GOSUMDB="$STREETZ_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${STREETZ_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/streetz

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$STREETZ_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Built: $output"
}

write_checksums() {
  [ "$STREETZ_PACKAGE" = "1" ] || return 0
  checksum_file="$STREETZ_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$STREETZ_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$STREETZ_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum or shasum was not found, skipping SHA256SUMS"
    return 0
  fi
  ok "Checksums: $checksum_file"
}

mkdir -p "$STREETZ_OUTPUT_DIR"
if [ "$STREETZ_PACKAGE" = "1" ]; then mkdir -p "$STREETZ_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$STREETZ_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "STREETZ_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$STREETZ_PACKAGE" = "1" ]; then
  write_checksums
  info "Release archives written to: $STREETZ_PACKAGE_DIR"
fi
