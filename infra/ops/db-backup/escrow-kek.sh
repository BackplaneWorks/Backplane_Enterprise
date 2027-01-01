#!/usr/bin/env bash
# Backplane Enterprise: put BP_KEK in escrow, and prove the escrowed file opens.
# The key's owner runs both commands in a terminal on their own computer.
#
#   escrow-kek.sh save  <remote command> <output.age> [settings file on the server]
#   escrow-kek.sh check <file.age> <env-meta.json from a backup>
#
# <remote command> runs its one argument as a shell command on the server.
# `age` asks for the passphrase itself, on the terminal and without echo; this
# script never sees it, and it is not an argument, a variable or a file. The
# key goes from the server straight into `age`: it is never shown, and never
# written unencrypted. `check` prints only "match" or "no match".

set -euo pipefail
umask 077
usage() { sed -n '5,6s/^# *//p' "$0" >&2; exit 2; }
die() { echo "escrow-kek: ERROR: $*" >&2; exit 1; }
command -v age >/dev/null || die "age is not installed"

save() {
  local remote="$1" out="$2" env_file="${3:-/etc/backplane-enterprise.env}" read_kek length
  [[ "$env_file" =~ ^[A-Za-z0-9/._-]+$ ]] || die "unexpected settings path"
  [[ ! -e "$out" && ! -e "$out.partial" ]] || die "$out or $out.partial exists; choose another name"
  read_kek="sudo sed -n 's/^BP_KEK=//p' $env_file | tr -d '\\n'"
  length="$("$remote" "$read_kek | wc -c" </dev/null)" || die "could not reach the server"
  [[ "$length" =~ ^[0-9]+$ ]] && ((length >= 32)) || die "the server has no BP_KEK in $env_file"
  PARTIAL="$out.partial"
  trap 'rm -f -- "${PARTIAL:?}"' EXIT
  echo "Type a passphrase of six or more random words. Nobody can recover it for you." >&2
  "$remote" "$read_kek" </dev/null | age --encrypt --passphrase -o "$PARTIAL" || die "nothing was saved"
  mv -- "$PARTIAL" "$out"
  echo "saved $out"
  echo "Now prove it opens with the check command. Keep the file and its passphrase in two different places, neither of them the server."
}

check() {
  local file="$1" meta="$2" want got
  want="$(jq -er '.env.BP_KEK | ltrimstr("sha256:")' "$meta" 2>/dev/null)" || die "no BP_KEK fingerprint in $meta"
  [[ "$want" =~ ^[0-9a-f]{16}$ ]] || die "no BP_KEK fingerprint in $meta"
  if got="$(age --decrypt "$file" | sha256sum | cut -c1-16)" && [[ "$got" == "$want" ]]; then
    echo "match"
  else
    echo "no match"
    exit 1
  fi
}

case "${1:-}" in
  save) (($# == 3 || $# == 4)) || usage; shift; save "$@" ;;
  check) (($# == 3)) || usage; shift; check "$@" ;;
  *) usage ;;
esac
