#!/usr/bin/env bash
# Builds each arm's compiler and, with it, kilim's bench/core.iyi --release,
# with the Markdown relayout split by phase.
set -euo pipefail
mkdir -p out src rel dl
exe=
[ "$RUNNER_OS" = Windows ] && exe=.exe
release() { # TAG -> the path of that release's iyi
  if [ ! -d rel/$1 ]; then
    if [ "$RUNNER_OS" = Windows ]; then asset=iyi-${1#v}-windows-x86_64.zip; else asset=iyi-${1#v}-linux-x86_64.tar.gz; fi
    mkdir -p dl/$1 rel/$1
    gh release download $1 -R iyilang/iyi -p "$asset" -p SHA256SUMS -D dl/$1
    (cd dl/$1 && sha256sum -c --ignore-missing SHA256SUMS) >&2
    case $asset in
      *.zip) python -m zipfile -e dl/$1/$asset rel/$1 ;;
      *) tar -xzf dl/$1/$asset -C rel/$1 ;;
    esac
  fi
  find "$PWD/rel/$1" -type f -path "*/bin/iyi$exe"
}
git init -q kilim
git -C kilim fetch -q --depth 1 https://github.com/tuntii/kilim c9ed521d44644c34280ddc95dfa71ef104146d08
git -C kilim checkout -q FETCH_HEAD
python3 probe/.github/mdr/patch.py
seed=$(release v0.23.0-rc1)
if [ "$RUNNER_OS" = Windows ]; then seed=$(cygpath -m "$seed"); fi
: > out/arms
while read -r name ref rest; do
  case $name in ''|'#'*) continue ;; esac
  case $ref in
    release:*) iyi=$(release ${ref#release:}) ;;
    *)
      git init -q src/$name
      git -C src/$name fetch -q https://github.com/$GITHUB_REPOSITORY "$ref" ||
        git -C src/$name fetch -q https://github.com/iyilang/iyi "$ref"
      git -C src/$name checkout -q FETCH_HEAD
      if [ "$RUNNER_OS" = Windows ]; then
        (cd src/$name && make -f Makefile.win seed="$seed" < /dev/null)
      else
        (cd src/$name && make seed="$seed" < /dev/null)
      fi
      iyi=$PWD/src/$name/.build/iyi$exe
      ;;
  esac
  (cd kilim && IYI_CACHE_DIR=$(mktemp -d) "$iyi" build --release -o "$OLDPWD/out/core-$name$exe" bench/core.iyi)
  echo "$name" >> out/arms
  if [ "$name" = base ]; then
    # The same compiler with wrap_row copied into wrap, as LLVM did it.
    cp -r kilim kilim-inl
    sed -i 's/^  def wrap_row(/  @[AlwaysInline]\n  def wrap_row(/' kilim-inl/kilim/markdown_view.iyi
    grep -q -A1 'AlwaysInline' kilim-inl/kilim/markdown_view.iyi
    (cd kilim-inl && IYI_CACHE_DIR=$(mktemp -d) "$iyi" build --release -o "$OLDPWD/out/core-rowinl$exe" bench/core.iyi)
    echo rowinl >> out/arms
    # wrap too, into its caller.
    sed -i 's/^  def wrap(c : Canvas) : Nil$/  @[AlwaysInline]\n  def wrap(c : Canvas) : Nil/' kilim-inl/kilim/markdown_view.iyi
    (cd kilim-inl && IYI_CACHE_DIR=$(mktemp -d) "$iyi" build --release -o "$OLDPWD/out/core-bothinl$exe" bench/core.iyi)
    echo bothinl >> out/arms
  fi
done < probe/.github/mdr/arms.txt
ls -l out
