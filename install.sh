#!/bin/sh
# Installs Smokescreen (smk) for the current user (macOS, Linux). No sudo needed.
#   curl -fsSL https://raw.githubusercontent.com/arpatell/smokescreen/main/install.sh | sh
# Options (environment variables):
#   SMK_VERSION      a release to install, like v1.0.0 (default: the latest)
#   SMK_INSTALL_DIR  where to put smk (default: ~/.local/bin)
#   SMK_FROM         install this local smk binary instead of downloading one
#   SMK_REQUIRE_ATTESTATION  set to 1 to refuse to install unless the GitHub CLI
#                    (gh, signed in) confirms the file's signed build provenance
# Running it again updates smk and keeps your vault.
set -eu

REPO="arpatell/smokescreen"
DIR="${SMK_INSTALL_DIR:-$HOME/.local/bin}"

fail() { echo "smk install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "needs $1"; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ -n "${SMK_FROM:-}" ]; then
  [ -f "$SMK_FROM" ] || fail "$SMK_FROM not found"
  cp "$SMK_FROM" "$tmp/smk"
else
  need curl
  case "$(uname -s)" in
    Darwin) os=macos ;;
    Linux) os=linux ;;
    *) fail "unsupported OS $(uname -s); on Windows use install.ps1" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=aarch64 ;;
    *) fail "unsupported CPU $(uname -m)" ;;
  esac
  # An x86_64 shell under Rosetta still gets the native Apple silicon build.
  if [ "$os" = macos ] && [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
    arch=aarch64
  fi
  asset="smk-$os-$arch"
  if [ -n "${SMK_VERSION:-}" ]; then
    base="https://github.com/$REPO/releases/download/$SMK_VERSION"
  else
    base="https://github.com/$REPO/releases/latest/download"
  fi
  echo "Downloading $asset ..."
  curl -fsSL -o "$tmp/smk" "$base/$asset" || fail "download failed: $base/$asset"
  curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || fail "download failed: $base/SHA256SUMS"
  expected="$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")"
  [ -n "$expected" ] || fail "$asset is not listed in SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/smk" | awk '{print $1}')"
  else
    need shasum
    actual="$(shasum -a 256 "$tmp/smk" | awk '{print $1}')"
  fi
  [ "$expected" = "$actual" ] || fail "checksum mismatch for $asset; not installing"
  # Signed build provenance: the file was built by this repository's release
  # workflow on GitHub's own runners, not uploaded by hand.
  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    cp "$tmp/smk" "$tmp/$asset"
    gh attestation verify "$tmp/$asset" --repo "$REPO" \
      --signer-workflow "$REPO/.github/workflows/release.yml" --deny-self-hosted-runners >/dev/null 2>&1 \
      || fail "$asset has no valid build attestation from $REPO; not installing"
    rm -f "$tmp/$asset"
    echo "Verified: built by $REPO's release workflow."
  elif [ -n "${SMK_REQUIRE_ATTESTATION:-}" ]; then
    fail "SMK_REQUIRE_ATTESTATION is set, but the GitHub CLI (gh) is missing or not signed in"
  else
    echo "Checksum OK. To also check its signed build provenance, install the GitHub CLI (gh) and sign in."
  fi
fi

mkdir -p "$DIR"
chmod +x "$tmp/smk"
# An older smk's safe may be running: stop it so the new one takes over.
if [ -x "$DIR/smk" ]; then "$DIR/smk" stop >/dev/null 2>&1 || true; fi
mv "$tmp/smk" "$DIR/smk"

echo "Installed $("$DIR/smk" --version) to $DIR/smk"
# Start at login, put smk on PATH (in ~/.zshrc, ~/.bashrc, ~/.profile), set the
# global settings, start the safe and open the Smokescreen window.
"$DIR/smk" __setup || fail "setup failed"
case ":$PATH:" in
  *":$DIR:"*) ;;
  *) echo "New terminals find smk. In this one, run: . \"$HOME/.smokescreen/env.sh\"" ;;
esac
