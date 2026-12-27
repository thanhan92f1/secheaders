#!/usr/bin/env bash
# Installs the secheaders binary for the GitHub Action (see action.yml).
# Inputs (environment): INPUT_VERSION, ACTION_REF, ACTION_PATH.
# Output: SECHEADERS_BIN is appended to $GITHUB_ENV.
set -euo pipefail

repo="thanhan92f1/secheaders"
version="${INPUT_VERSION:-}"
if [ -z "$version" ]; then
  if [[ "${ACTION_REF:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    version="$ACTION_REF"
  else
    version="latest"
  fi
fi

dest="${RUNNER_TEMP:-/tmp}/secheaders-bin"
mkdir -p "$dest"

if [ "$version" = "source" ]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "::error::version: source needs Go on the runner (use actions/setup-go)" >&2
    exit 1
  fi
  bin="$dest/secheaders"
  if [ "${RUNNER_OS:-}" = "Windows" ]; then bin="$bin.exe"; fi
  (cd "$ACTION_PATH" && go build -trimpath -o "$bin" ./cmd/secheaders)
  echo "SECHEADERS_BIN=$bin" >> "$GITHUB_ENV"
  exit 0
fi

case "${RUNNER_OS:-$(uname -s)}" in
  Linux) os=linux ;;
  macOS | Darwin) os=darwin ;;
  Windows) os=windows ;;
  *) echo "::error::unsupported runner OS ${RUNNER_OS:-}" >&2; exit 1 ;;
esac
case "${RUNNER_ARCH:-$(uname -m)}" in
  X64 | x86_64 | amd64) arch=amd64 ;;
  ARM64 | arm64 | aarch64) arch=arm64 ;;
  *) echo "::error::unsupported runner architecture ${RUNNER_ARCH:-}" >&2; exit 1 ;;
esac
if [ "$os" = "windows" ] && [ "$arch" != "amd64" ]; then
  echo "::error::only windows/amd64 binaries are published" >&2
  exit 1
fi

asset="secheaders_${os}_${arch}"
if [ "$os" = "windows" ]; then asset="$asset.exe"; fi
if [ "$version" = "latest" ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

curl -fsSL --retry 3 -o "$dest/$asset" "$base/$asset"
curl -fsSL --retry 3 -o "$dest/SHA256SUMS" "$base/SHA256SUMS"
(
  cd "$dest"
  grep " $asset\$" SHA256SUMS > SHA256SUMS.mine || { echo "::error::$asset not listed in SHA256SUMS" >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS.mine
  else
    shasum -a 256 -c SHA256SUMS.mine
  fi
)
chmod +x "$dest/$asset"
echo "SECHEADERS_BIN=$dest/$asset" >> "$GITHUB_ENV"
"$dest/$asset" --version
