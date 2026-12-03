#!/usr/bin/env bash
# Builds the MOIRÉ Stage 4 release archives in dist/:
#
#   moire-tails-stage4.zip      Tails 7 package (also runs on Linux desktops)
#   moire-linux-x86_64.tar.gz   Linux desktop package
#   moire-raspberry-pi.tar.gz   node source + vendored dependencies + build.sh
#   SHA256SUMS.txt
#
# Every archive is checked for runtime data, personal paths and private keys
# before the checksums are written. Archive metadata carries no user names.
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DIST="$ROOT_DIR/dist"
STAGE="$DIST/release-staging"
# Highest glibc symbol version the binaries may need: Tails 7 = Debian 13.
MAX_GLIBC="${MAX_GLIBC:-2.41}"

for tool in go flutter tar sha256sum objdump file dpkg-query python3; do
  command -v "$tool" >/dev/null || { printf 'missing tool: %s\n' "$tool" >&2; exit 1; }
done
[[ -f "$ROOT_DIR/LICENSE" && -f "$ROOT_DIR/AUDIT-FINAL.txt" ]] ||
  { printf 'LICENSE and AUDIT-FINAL.txt must exist\n' >&2; exit 1; }

rm -rf -- "$STAGE"
rm -f -- "$DIST/moire-tails-stage4.zip" "$DIST/moire-linux-x86_64.tar.gz" \
  "$DIST/moire-raspberry-pi.tar.gz" "$DIST/SHA256SUMS.txt"
mkdir -p "$STAGE"

# Deterministic, anonymous tar metadata.
anon_tar() { # archive dir-name (run inside $STAGE)
  tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-$(git -C "$ROOT_DIR" log -1 --format=%ct)}" \
    -czf "$1" "$2"
}

# Zip with sorted entries, fixed timestamps, no owner names or extra fields.
anon_zip() { # archive dir-name (run inside $STAGE)
  python3 - "$1" "$2" "${SOURCE_DATE_EPOCH:-$(git -C "$ROOT_DIR" log -1 --format=%ct)}" <<'PY'
import os, sys, time, zipfile
archive, top, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
stamp = time.gmtime(max(epoch, 315532800))[:6]
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, dirs, files in os.walk(top):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            info = zipfile.ZipInfo(path, stamp)
            mode = os.stat(path).st_mode
            info.external_attr = ((0o755 if mode & 0o111 else 0o644) | 0o100000) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as f:
                z.writestr(info, f.read())
PY
}

# --- third-party notices -----------------------------------------------------
notices() { # package-dir
  local out="$1/THIRD-PARTY-NOTICES.txt" modcache
  modcache="$(go env GOMODCACHE)"
  {
    printf 'MOIRÉ Stage 4 — third-party notices\n'
    printf 'MOIRÉ itself is licensed under LICENSE. The components below keep their own licenses.\n'
    while read -r path version; do
      local dir="$modcache/$(printf '%s' "$path" | sed -E 's/([A-Z])/!\L\1/g')@$version"
      local license
      license="$(ls "$dir"/LICENSE* "$dir"/COPYING* 2>/dev/null | head -1 || true)"
      [[ -n "$license" ]] || continue
      printf '\n\n==== Go module %s %s ====\n\n' "$path" "$version"
      cat "$license"
    done < <(cd "$ROOT_DIR" && go list -m -f '{{if not .Main}}{{.Path}} {{.Version}}{{end}}' all 2>/dev/null)
    printf '\n\n==== Go standard library ====\n\n'
    local goroot
    goroot="$(go env GOROOT)"
    # The Go distribution's LICENSE; Debian packages ship it as a copyright
    # file; the golang.org/x modules carry the identical Go Authors license.
    local golicense
    golicense="$(ls "$goroot/LICENSE" /usr/share/doc/golang-*-src/copyright \
      /usr/share/doc/golang-*-go/copyright "$modcache"/golang.org/x/crypto@*/LICENSE 2>/dev/null | head -1 || true)"
    [[ -n "$golicense" ]] || { printf 'Go license text not found\n' >&2; exit 1; }
    cat "$golicense"
    if [[ -d "$1/app" ]]; then
      printf '\n\n==== Flutter engine and framework ====\n\n'
      cat "$(dirname "$(dirname "$(readlink -f "$(command -v flutter)")")")/LICENSE"
      printf '\n\n==== Tor ====\n\n'
      cat /usr/share/doc/tor/copyright
      local library package
      for library in "$1"/lib/*; do
        package="$(dpkg -S "$(basename "$library")" 2>/dev/null | head -1 | cut -d: -f1 || true)"
        [[ -n "$package" && -f "/usr/share/doc/$package/copyright" ]] || continue
        printf '\n\n==== %s (Debian/Ubuntu package %s) ====\n\n' "$(basename "$library")" "$package"
        cat "/usr/share/doc/$package/copyright"
      done
    fi
  } >"$out"
}

check_glibc() { # dir
  local worst="0" file version
  while IFS= read -r -d '' file; do
    file -b "$file" | grep -q ELF || continue
    # Some ELF files (e.g. the Dart AOT snapshot) reference no glibc symbol.
    version="$({ objdump -T "$file" 2>/dev/null || true; } | { grep -o 'GLIBC_[0-9.]*' || true; } |
      sed 's/GLIBC_//' | sort -V | tail -1)"
    [[ -n "$version" ]] || continue
    if [[ "$(printf '%s\n%s\n' "$version" "$MAX_GLIBC" | sort -V | tail -1)" != "$MAX_GLIBC" ]]; then
      printf 'refusing to package: %s needs glibc %s (> %s, Tails 7)\n' "${file#$1/}" "$version" "$MAX_GLIBC" >&2
      return 1
    fi
    [[ "$(printf '%s\n%s\n' "$version" "$worst" | sort -V | tail -1)" == "$version" ]] && worst="$version"
  done < <(find "$1" -type f -print0)
  printf 'glibc requirement of %s: %s (limit %s)\n' "$(basename "$1")" "$worst" "$MAX_GLIBC"
}

# --- 1. Tails package ---------------------------------------------------------
"$ROOT_DIR/package_tails.sh" "$STAGE/moire-tails"
TAILS="$STAGE/moire-tails"
# No build paths in shipped binaries.
strip --strip-debug "$TAILS/app/moire-bridge" 2>/dev/null || true
install -m 0644 "$ROOT_DIR/LICENSE" "$ROOT_DIR/AUDIT-FINAL.txt" "$TAILS/"
notices "$TAILS"
check_glibc "$TAILS"
(cd "$STAGE" && anon_zip "$DIST/moire-tails-stage4.zip" moire-tails)

# --- 2. Linux desktop package -------------------------------------------------
LINUX="$STAGE/moire-linux-x86_64"
cp -a "$TAILS" "$LINUX"
rm -f -- "$LINUX/setup-tails-onion-grater.sh" "$LINUX/moire.desktop" "$LINUX/README.txt"
install -m 0644 "$ROOT_DIR/packaging/linux/README.txt" "$LINUX/README.txt"
(cd "$STAGE" && anon_tar "$DIST/moire-linux-x86_64.tar.gz" moire-linux-x86_64)

# --- 3. Raspberry Pi node: source, vendored modules, build.sh ------------------
PI="$STAGE/moire-raspberry-pi"
mkdir -p "$PI"
(
  cd "$ROOT_DIR"
  git ls-files --cached --others --exclude-standard -z -- \
    go.mod go.sum LICENSE README.md AUDIT-FINAL.txt specifications \
    cmd bridge cwtch internal privacy packaging/raspberry-pi |
    xargs -0 cp --parents -t "$PI"
)
install -m 0755 "$ROOT_DIR/packaging/raspberry-pi/build.sh" "$PI/build.sh"
(cd "$PI" && go mod vendor)
notices "$PI"
(cd "$STAGE" && anon_tar "$DIST/moire-raspberry-pi.tar.gz" moire-raspberry-pi)

# --- 4. Content checks, then checksums ----------------------------------------
verify_tree() { # dir
  local dir="$1" bad=0
  if find "$dir" \( -name 'moire-data' -o -name '*.db' -o -name 'SALT' -o -name 'ui.globals' \
    -o -name 'access.guard' -o -name 'panic-password.json' -o -name '.moire-instance.lock' \
    -o -name '*.session' -o -name 'torrc' -o -name '*.swp' -o -name '*~' -o -name '.wipe-*' \) | grep -q .; then
    printf '%s contains runtime or temporary files\n' "$dir" >&2; bad=1
  fi
  if grep -r -I -l -E 'BEGIN [A-Z ]*PRIVATE KEY' "$dir" | grep -q .; then
    printf '%s contains a private key\n' "$dir" >&2; bad=1
  fi
  # Personal paths of the build machine, in text and in binaries.
  if grep -r -a -l -F -e "$HOME" -e "$(whoami)@" "$dir" | grep -q .; then
    grep -r -a -l -F -e "$HOME" -e "$(whoami)@" "$dir" >&2
    printf '%s contains paths of the build machine\n' "$dir" >&2; bad=1
  fi
  return "$bad"
}
for tree in "$TAILS" "$LINUX" "$PI"; do
  verify_tree "$tree"
done

(cd "$DIST" && sha256sum moire-tails-stage4.zip moire-linux-x86_64.tar.gz moire-raspberry-pi.tar.gz >SHA256SUMS.txt)
cat "$DIST/SHA256SUMS.txt"
ls -lh "$DIST"/moire-tails-stage4.zip "$DIST"/moire-linux-x86_64.tar.gz "$DIST"/moire-raspberry-pi.tar.gz
