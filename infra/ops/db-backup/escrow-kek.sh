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

# True for <id>:<canonical base64 of 32 bytes>. awk, so that the key is never in
# a shell variable, where `bash -x` would print it.
VALID='v ~ /^[A-Za-z0-9_-]+:[A-Za-z0-9+\/]+[AEIMQUYcgkosw048]=$/ && length(v) - index(v, ":") == 44'

save() {
  local remote="$1" out="$2" env_file="${3:-/etc/backplane-enterprise.env}" read_kek
  [[ "$env_file" =~ ^[A-Za-z0-9/._-]+$ ]] || die "unexpected settings path"
  [[ ! -e "$out" && ! -L "$out" ]] || die "$out exists; choose another name"
  # One read on the server, checked there: nothing is sent unless the settings
  # hold exactly one BP_KEK line and it is a valid key.
  read_kek="sudo env LC_ALL=C awk '/^BP_KEK=/ { n++; v = substr(\$0, 8) }
    END { if (n == 1 && $VALID) printf \"%s\", v; else exit 1 }' $env_file"
  PARTIAL="$(mktemp "$(dirname -- "$out")/.kek-escrow.XXXXXX")" || die "cannot write beside $out"
  trap 'rm -f -- "${PARTIAL:?}"' EXIT
  echo "Type a passphrase of six or more random words. Nobody can recover it for you." >&2
  # pipefail: a failed read fails this line even though age encrypted nothing.
  "$remote" "$read_kek" </dev/null | age --encrypt --passphrase >"$PARTIAL" ||
    die "nothing was saved: the key could not be read, or the passphrases differ"
  # A hard link never replaces a file that appeared in the meantime.
  ln -T -- "$PARTIAL" "$out" || die "$out exists; nothing was replaced"
  echo "saved $out"
  echo "Now prove it opens with the check command. Keep the file and its passphrase in two different places, neither of them the server."
}

check() {
  local file="$1" meta="$2" want got
  want="$(jq -er '.env.BP_KEK | ltrimstr("sha256:")' "$meta" 2>/dev/null)" || die "no BP_KEK fingerprint in $meta"
  [[ "$want" =~ ^[0-9a-f]{16}$ ]] || die "no BP_KEK fingerprint in $meta"
  # The mark shows awk where the content ends, so any extra byte is refused.
  if got="$({ age --decrypt "$file" && printf '!'; } |
    LC_ALL=C awk '{ n++; v = substr($0, 1, length($0) - 1); mark = substr($0, length($0)) }
      END { if (n == 1 && mark == "!" && '"$VALID"') printf "%s", v; else exit 1 }' |
    sha256sum | cut -c1-16)" && [[ "$got" == "$want" ]]; then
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
