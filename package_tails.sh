#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${1:-$ROOT_DIR/dist/moire-tails}"
if [[ "$OUTPUT_DIR" != /* ]]; then
  OUTPUT_DIR="$ROOT_DIR/$OUTPUT_DIR"
fi

if [[ -e "$OUTPUT_DIR" ]]; then
  printf 'Output path already exists: %s\n' "$OUTPUT_DIR" >&2
  exit 1
fi

TOR_SOURCE="${TOR_BINARY:-}"
if [[ -z "$TOR_SOURCE" ]]; then
  TOR_SOURCE="$(command -v tor || true)"
fi
if [[ -z "$TOR_SOURCE" || ! -x "$TOR_SOURCE" ]]; then
  printf 'Tor executable not found; install Tor or set TOR_BINARY.\n' >&2
  exit 1
fi
TOR_SOURCE="$(readlink -f -- "$TOR_SOURCE")"

command -v flutter >/dev/null
command -v ldd >/dev/null
command -v awk >/dev/null

"$ROOT_DIR/build_linux.sh"

BUNDLE_DIR="$ROOT_DIR/ui/build/linux/x64/release/bundle"
if [[ ! -x "$BUNDLE_DIR/moire" ]]; then
  printf 'Flutter release executable is missing: %s/moire\n' "$BUNDLE_DIR" >&2
  exit 1
fi
if [[ ! -x "$BUNDLE_DIR/moire-bridge" ]]; then
  printf 'Cwtch bridge executable is missing: %s/moire-bridge\n' "$BUNDLE_DIR" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR/app" "$OUTPUT_DIR/tor" "$OUTPUT_DIR/lib"
cp -a "$BUNDLE_DIR/." "$OUTPUT_DIR/app/"

# Never ship runtime data: running MOIRÉ from the build bundle creates
# moire-data/ (profiles, keys, Tor state) beside the executables, and MOIRÉ
# 2.x stored the same entries inside Flutter's data/ directory.
rm -rf -- "$OUTPUT_DIR/app/moire-data"
for entry in profiles databases tor SALT ui.globals panic-password.json \
  tor-socks5-proxy cover-traffic .moire-instance.lock .moire-data; do
  rm -rf -- "$OUTPUT_DIR/app/data/$entry"
done
leftover="$(find "$OUTPUT_DIR/app" \( -name '*.db' -o -name 'torrc' -o -name 'SALT' \
  -o -name '.moire-data' -o -name 'panic-password.json' -o \( -type d -name profiles \) \) -print -quit)"
if [[ -n "$leftover" ]]; then
  printf 'Refusing to package runtime data: %s\n' "$leftover" >&2
  exit 1
fi
cp -L "$TOR_SOURCE" "$OUTPUT_DIR/tor/tor"

collect_libraries() {
  local binary="$1"
  local dependencies library basename destination

  dependencies="$(ldd "$binary")"
  if [[ "$dependencies" == *"not found"* ]]; then
    printf 'Unresolved shared-library dependency for %s\n' "$binary" >&2
    return 1
  fi

  while IFS= read -r library; do
    [[ -f "$library" ]] || continue
    basename="${library##*/}"
    case "$basename" in
      ld-linux*|ld64.so*|libc.so*|libm.so*|libpthread.so*|libdl.so*|librt.so*|libresolv.so*|libnss_*.so*)
        continue
        ;;
    esac
    destination="$OUTPUT_DIR/lib/$basename"
    if [[ -e "$destination" ]]; then
      if ! cmp -s "$library" "$destination"; then
        printf 'Conflicting shared library basename: %s\n' "$basename" >&2
        return 1
      fi
      continue
    fi
    cp -L "$library" "$destination"
  done < <(printf '%s\n' "$dependencies" | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }')
}

collect_libraries "$OUTPUT_DIR/app/moire"
collect_libraries "$OUTPUT_DIR/app/moire-bridge"
collect_libraries "$OUTPUT_DIR/tor/tor"
while IFS= read -r -d '' library; do
  collect_libraries "$library"
done < <(find "$OUTPUT_DIR/app" -type f \( -name '*.so' -o -name '*.so.*' \) -print0)

cat >"$OUTPUT_DIR/start-moire.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

PACKAGE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$PACKAGE_DIR/tor:$PATH"
# Only defaults: values the user already exported (MOIRE_DATA_DIR in
# particular) are kept as they are.
if [[ -n "${MOIRE_DATA_DIR:-}" ]]; then
  export MOIRE_DATA_DIR
fi
export MOIRE_TOR_EXECUTABLE="${MOIRE_TOR_EXECUTABLE:-$PACKAGE_DIR/tor/tor}"
export MOIRE_TOR_SOCKS5_PROXY="${MOIRE_TOR_SOCKS5_PROXY:-127.0.0.1:9050}"
export LD_LIBRARY_PATH="$PACKAGE_DIR/lib:$PACKAGE_DIR/app${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$PACKAGE_DIR/app/moire" "$@"
EOF
chmod +x "$OUTPUT_DIR/start-moire.sh"

printf 'Tails package created at %s\n' "$OUTPUT_DIR"
printf 'Launch it with: %s/start-moire.sh\n' "$OUTPUT_DIR"
