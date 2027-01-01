#!/usr/bin/env bash
set -euo pipefail

# Build cross-platform release artifacts for walkabout-vpn:
# - Linux amd64 + arm64 .deb and .rpm packages via nfpm
# - Windows x86_64 .zip bundle (when x86_64-pc-windows-gnu target and mingw linker are installed)
# - dist/SHA256SUMS manifest
export PATH="${HOME}/.cargo/bin:${HOME}/.local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [ ! -f "${REPO_ROOT}/Cargo.toml" ]; then
  echo "FAIL: Cargo.toml not found in ${REPO_ROOT}" >&2
  exit 1
fi

VERSION="$(awk -F'"' '/^version =/{print $2; exit}' Cargo.toml)"
if [ -z "${VERSION}" ]; then
  echo "FAIL: Could not parse version from Cargo.toml" >&2
  exit 1
fi
PKG_RELEASE="${PKG_RELEASE:-2}"
PKG_VER="${VERSION}"
if [ "${PKG_RELEASE}" != "1" ]; then
  PKG_VER="${VERSION}-${PKG_RELEASE}"
fi

OUT_DIR="${REPO_ROOT}/dist"
mkdir -p "${OUT_DIR}"

INSTALLED_TARGETS="$(rustup target list --installed 2>/dev/null || true)"
HOST_ARCH="$(uname -m)"

has_target() {
  printf '%s\n' "${INSTALLED_TARGETS}" | grep -qx "$1"
}

echo "=== 1. Building walkabout-vpn v${VERSION} release binaries ==="
BUILT_LINUX_PAIRS=()

for pair in "amd64:x86_64-unknown-linux-gnu" "arm64:aarch64-unknown-linux-gnu"; do
  arch="${pair%%:*}"
  triple="${pair##*:}"

  if ! has_target "${triple}"; then
    echo "NOTE: Rust target ${triple} not installed; skipping Linux ${arch}."
    continue
  fi

  if [ "${arch}" = "arm64" ] && [ "${HOST_ARCH}" != "aarch64" ] && [ "${HOST_ARCH}" != "arm64" ]; then
    if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
      echo "NOTE: aarch64-linux-gnu-gcc not installed; skipping Linux arm64 cross-compile."
      continue
    fi
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      cargo build --release --target "${triple}"
  elif [ "${arch}" = "amd64" ] && [ "${HOST_ARCH}" != "x86_64" ] && [ "${HOST_ARCH}" != "amd64" ]; then
    if ! command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
      echo "NOTE: x86_64-linux-gnu-gcc not installed; skipping Linux amd64 cross-compile."
      continue
    fi
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
      cargo build --release --target "${triple}"
  else
    cargo build --release --target "${triple}"
  fi

  BUILT_LINUX_PAIRS+=("${pair}")
done

WIN_BUILT=0
if has_target "x86_64-pc-windows-gnu" && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
    cargo build --release --target x86_64-pc-windows-gnu
  WIN_BUILT=1
else
  echo "NOTE: x86_64-pc-windows-gnu target or x86_64-w64-mingw32-gcc not available; skipping Windows bundle."
fi

if [ "${#BUILT_LINUX_PAIRS[@]}" -eq 0 ] && [ "${WIN_BUILT}" -eq 0 ]; then
  echo "FAIL: No release targets were built." >&2
  exit 1
fi

echo "=== 2. Packaging .deb, .rpm, and Windows .zip ==="
TMP_NFPM=""
WIN_STAGE=""
cleanup() {
  [ -n "${TMP_NFPM}" ] && rm -f "${TMP_NFPM}" || true
  [ -n "${WIN_STAGE}" ] && rm -rf "${WIN_STAGE}" || true
}
trap cleanup EXIT

ARTIFACTS=()

if [ "${#BUILT_LINUX_PAIRS[@]}" -gt 0 ]; then
  if ! command -v nfpm >/dev/null 2>&1; then
    echo "FAIL: nfpm is required to build .deb and .rpm packages." >&2
    exit 1
  fi

  for pair in "${BUILT_LINUX_PAIRS[@]}"; do
    arch="${pair%%:*}"
    triple="${pair##*:}"
    export ARCH="${arch}"
    export VERSION
    export PKG_RELEASE
    export BIN_PATH="./target/${triple}/release/walkabout-vpn"

    TMP_NFPM="$(mktemp)"
    envsubst '${ARCH} ${VERSION} ${PKG_RELEASE} ${BIN_PATH}' < packaging/nfpm.yaml > "${TMP_NFPM}"

    DEB_NAME="walkabout-vpn_${PKG_VER}_${arch}.deb"
    RPM_NAME="walkabout-vpn_${PKG_VER}_${arch}.rpm"
    nfpm package -f "${TMP_NFPM}" -p deb -t "${OUT_DIR}/${DEB_NAME}"
    nfpm package -f "${TMP_NFPM}" -p rpm -t "${OUT_DIR}/${RPM_NAME}"
    rm -f "${TMP_NFPM}"
    TMP_NFPM=""

    ARTIFACTS+=("${DEB_NAME}" "${RPM_NAME}")
  done
fi

if [ "${WIN_BUILT}" -eq 1 ]; then
  WIN_STAGE="$(mktemp -d)"
  cp target/x86_64-pc-windows-gnu/release/walkabout-vpn.exe "${WIN_STAGE}/"
  cp packaging/install-windows.ps1 packaging/uninstall-windows.ps1 "${WIN_STAGE}/"
  [ -f README.md ] && cp README.md "${WIN_STAGE}/"
  [ -f LICENSE ] && cp LICENSE "${WIN_STAGE}/"

  ZIP_NAME="walkabout-vpn_${VERSION}_windows_x86_64.zip"
  (
    cd "${WIN_STAGE}"
    python3 -c '
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for name in sorted(os.listdir(".")):
        zf.write(name, name)
' "${OUT_DIR}/${ZIP_NAME}"
  )
  rm -rf "${WIN_STAGE}"
  WIN_STAGE=""
  ARTIFACTS+=("${ZIP_NAME}")
  echo "Created Windows bundle: ${OUT_DIR}/${ZIP_NAME}"
fi

echo "=== 3. Writing dist/SHA256SUMS ==="
(
  cd "${OUT_DIR}"
  printf '%s\n' "${ARTIFACTS[@]}" | sort | xargs sha256sum > SHA256SUMS
  sha256sum -c SHA256SUMS
)

echo "=== 4. Package Verification ==="
if command -v dpkg-deb >/dev/null 2>&1; then
  for pair in "${BUILT_LINUX_PAIRS[@]}"; do
    arch="${pair%%:*}"
    DEB_PATH="${OUT_DIR}/walkabout-vpn_${PKG_VER}_${arch}.deb"
    echo "--- dpkg-deb -I ${DEB_PATH} ---"
    dpkg-deb -I "${DEB_PATH}"
    echo "--- dpkg-deb -c ${DEB_PATH} ---"
    dpkg-deb -c "${DEB_PATH}"
  done
fi

ls -lh "${OUT_DIR}"
