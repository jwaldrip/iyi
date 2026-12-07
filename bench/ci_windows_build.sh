#!/usr/bin/env bash
# Check the Windows compiler artifact against this checkout before using it.
# make's aliases are phony, so ask about the files and their prerequisites.
set -euo pipefail

fail() {
  printf 'windows-build: %s: expected %s, found %s\n' "$1" "${2:-<empty>}" "${3:-<empty>}" >&2
  exit 1
}

case "${1:-}" in
  '') binaries=(crystal iyi) ;; # `crystal` is the compatibility binary.
  --crystal-only) binaries=(crystal) ;;
  *) fail argument '[--crystal-only]' "$1" ;;
esac

commit="$(git rev-parse --short HEAD)"
epoch="${SOURCE_DATE_EPOCH:-}"
if [ -z "$epoch" ] && [ -f src/SOURCE_DATE_EPOCH ]; then
  epoch="$(tr -d '\r' < src/SOURCE_DATE_EPOCH)"
fi
[ -n "$epoch" ] || epoch="$(git show -s --format=%ct HEAD)"

case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN* | Windows_NT) python=python ;;
  *) python=python3 ;;
esac
if build_date="$("$python" -c 'import datetime, sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).date())' "$epoch" 2>/dev/null)"; then
  :
else
  fail SOURCE_DATE_EPOCH 'a Unix timestamp' "$epoch"
fi
[ -n "${LLVM_VERSION:-}" ] || fail LLVM_VERSION 'a version' '<unset>'

for binary in "${binaries[@]}"; do
  path=".build/$binary.exe"
  if version="$("$path" --version 2>&1)"; then
    version="$(printf '%s' "$version" | tr -d '\r')"
  else
    code=$?
    fail "$path execution" 'exit 0' "exit $code"
  fi
  found_commit="$(printf '%s\n' "$version" | sed -n '1s/.*\[\([^]]*\)\].*/\1/p')"
  found_date="$(printf '%s\n' "$version" | sed -n '1s/.*(\([0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\)).*/\1/p')"
  [ "$found_commit" = "$commit" ] || fail "$path commit" "$commit" "$found_commit"
  [ "$found_date" = "$build_date" ] || fail "$path build date" "$build_date" "$found_date"
  if [ "$path" = ".build/crystal.exe" ]; then
    found_llvm="$(printf '%s\n' "$version" | sed -n 's/^LLVM: *//p')"
    [ "$found_llvm" = "$LLVM_VERSION" ] || fail "$path LLVM" "$LLVM_VERSION" "$found_llvm"
  fi
  if ! printf '%s\n' "$version" | grep -Fxq 'The compiler was not built in release mode.'; then
    fail "$path build mode" 'non-release' 'release or missing mode'
  fi
done

# Do not create a missing prerequisite: make -q must refuse that artifact.
# The artifact's times can predate checkout, so restore dependency order first.
for file in .build/crystal.rc .build/crystal.res; do
  [ ! -f "$file" ] || touch "$file"
done
for binary in "${binaries[@]}"; do
  touch ".build/$binary.exe"
done
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN* | Windows_NT)
    targets=(".build\\${binaries[0]}.exe")
    [ "${#binaries[@]}" -eq 1 ] || targets+=('.build\iyi.exe')
    ;;
  *)
    targets=('.build/crystal.exe')
    [ "${#binaries[@]}" -eq 1 ] || targets+=('.build/iyi.exe')
    ;;
esac
if output="$(make -f Makefile.win -q "${targets[@]}" 2>&1)"; then
  :
else
  code=$?
  fail 'make -q freshness' 'exit 0' "exit $code"
fi
printf 'windows-build: %s match this checkout and make -q says they are up to date\n' "${binaries[*]}"
