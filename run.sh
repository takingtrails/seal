#!/usr/bin/env bash
# Entry point. Everything else in this repository is encrypted.
#
#   ./run.sh            unlock (first time: asks for the passphrase), then start
#   ./run.sh unlock     decrypt the code and data into the working tree
#   ./run.sh seal       encrypt code + data for committing
#   ./run.sh status     show what's sealed and what isn't
#
# Requires age >= 1.3 (brew install age). Must stay readable without the key,
# so it is the one plaintext script, and deliberately knows as little as
# possible about what it unlocks.

set -euo pipefail
cd "$(dirname "$0")"

BUNDLE=app.age
STATE=.app-hash          # local only: "plain <hash>" / "cipher <hash>" of the last sync
CODE=(server.js lib public scripts examples docs)

die() { echo "run.sh: $*" >&2; exit 1; }

command -v age >/dev/null || die "age not installed — brew install age"
age-keygen --help 2>&1 | grep -q -- '-pq' || die "age too old — need >= 1.3 for post-quantum keys (brew upgrade age)"

present() { local p; for p in "${CODE[@]}"; do [ ! -e "$p" ] || printf '%s\n' "$p"; done; }

# Hash of the code as it stands: paths + contents, order-stable.
code_hash() {
  local root="${1:-.}"
  ( cd "$root"
    for p in "${CODE[@]}"; do [ ! -e "$p" ] || find "$p" -type f ! -name .DS_Store ! -name '*.pyc'; done \
      | LC_ALL=C sort | while IFS= read -r f; do printf '%s\n' "$f"; shasum -a 256 < "$f"; done \
      | shasum -a 256 | cut -d' ' -f1 )
}
file_hash() { [ -f "$1" ] && shasum -a 256 < "$1" | cut -d' ' -f1 || true; }
state_get() { [ -f "$STATE" ] && sed -n "s/^$1 //p" "$STATE" || true; }
state_put() { printf 'plain %s\ncipher %s\n' "$1" "$2" > "$STATE"; }

unwrap_key() {
  [ -f key.txt ] && return 0
  [ -f key.age ] || die "no key.age — this checkout has no key to unlock"
  [ -t 0 ] && [ -e /dev/tty ] || die "the first unlock needs a terminal: cd $(pwd) && ./run.sh unlock"
  echo "Passphrase:"
  ( umask 077; age -d -o key.txt key.age )
}

# Local-only search config: the code is gitignored, and ripgrep (and anything
# built on it) skips gitignored files unless told otherwise.
write_ignore() {
  { for p in "${CODE[@]}"; do printf '!/%s\n' "$p"; done; } > .ignore
}

unlock() {
  local force="${1:-}"
  unwrap_key
  if [ -f "$BUNDLE" ]; then
    local cipher_now cipher_was plain_was local_now
    cipher_now="$(file_hash "$BUNDLE")"
    cipher_was="$(state_get cipher)"
    plain_was="$(state_get plain)"
    if [ "$cipher_now" != "$cipher_was" ] || [ -z "$(present)" ] || [ "$force" = --force ]; then
      local tmp; tmp="$(mktemp -d "${TMPDIR:-/tmp}/unlock.XXXXXX")"
      age -d -i key.txt "$BUNDLE" | tar -xzf - -C "$tmp"
      local new_hash; new_hash="$(code_hash "$tmp")"
      local_now="$(code_hash .)"
      if [ -z "$(present)" ] || [ "$local_now" = "$new_hash" ] || [ "$local_now" = "$plain_was" ] || [ "$force" = --force ]; then
        if [ -n "$(present)" ] && [ "$local_now" != "$new_hash" ] && [ "$local_now" != "$plain_was" ]; then
          local bk; bk="trash/code-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$bk"
          present | while IFS= read -r p; do cp -R "$p" "$bk/"; done
          echo "local edits that were never sealed → $bk/"
        fi
        present | while IFS= read -r p; do rm -rf "$p"; done
        ( cd "$tmp" && for p in "${CODE[@]}"; do [ ! -e "$p" ] || mv "$p" "$OLDPWD/"; done )
        state_put "$new_hash" "$cipher_now"
        echo "code: unlocked"
      else
        rm -rf "$tmp"
        die "$BUNDLE changed upstream AND the local code has unsealed edits — seal or set them aside first (./run.sh unlock --force keeps a copy in trash/)"
      fi
      rm -rf "$tmp"
    else
      echo "code: up to date"
    fi
  elif [ -z "$(present)" ]; then
    die "no $BUNDLE and no code — nothing to run"
  fi
  write_ignore
  ./scripts/setup.sh
}

seal() {
  local force="${1:-}"
  [ -n "$(present)" ] || die "no code to seal"
  [ -f .age-recipient ] || die ".age-recipient missing"
  grep -q '^age1pq1' .age-recipient || die ".age-recipient is not post-quantum — run ./scripts/rekey.sh first"

  local plain_now cipher_now plain_was cipher_was
  plain_now="$(code_hash .)"
  cipher_now="$(file_hash "$BUNDLE")"
  plain_was="$(state_get plain)"
  cipher_was="$(state_get cipher)"

  if [ -n "$cipher_now" ] && [ -n "$cipher_was" ] && [ "$cipher_now" != "$cipher_was" ] && [ "$force" != --force ]; then
    die "$BUNDLE changed since your last unlock (a pull?) — ./run.sh unlock first, or seal --force to overwrite it"
  fi
  if [ "$plain_now" = "$plain_was" ] && [ -n "$cipher_now" ] && [ "$cipher_now" = "$cipher_was" ]; then
    echo "code: unchanged"
  else
    # COPYFILE_DISABLE keeps macOS from adding ._* resource-fork entries.
    local list=(); while IFS= read -r p; do list+=("$p"); done < <(present)
    COPYFILE_DISABLE=1 tar -czf - --exclude .DS_Store --exclude '*.pyc' --exclude __pycache__ "${list[@]}" \
      | age -R .age-recipient -o "$BUNDLE.tmp"
    mv -f "$BUNDLE.tmp" "$BUNDLE"
    state_put "$plain_now" "$(file_hash "$BUNDLE")"
    echo "code: sealed → $BUNDLE"
  fi
  ./scripts/pack.sh
}

status() {
  local plain_now; plain_now="$(code_hash .)"
  if [ -z "$(present)" ]; then echo "code: locked (run ./run.sh unlock)"
  elif [ "$plain_now" = "$(state_get plain)" ] && [ "$(file_hash "$BUNDLE")" = "$(state_get cipher)" ]; then echo "code: sealed, no local changes"
  else echo "code: local changes not yet sealed (./run.sh seal)"; fi
  grep -q '^age1pq1' .age-recipient 2>/dev/null && echo "key:  post-quantum (ML-KEM-768 + X25519)" || echo "key:  CLASSIC — run ./scripts/rekey.sh"
  [ -f key.txt ] && echo "lock: unlocked on this machine" || echo "lock: locked"
}

case "${1:-start}" in
  # Only unlocks when this checkout isn't set up yet: setup.sh re-decrypts
  # media.json from the sealed copy, which would drop unpacked local changes.
  start)  { [ -f key.txt ] && [ -f server.js ] && [ -f media.json ]; } || unlock
          exec node server.js ;;
  unlock) unlock "${2:-}" ;;
  seal)   seal "${2:-}" ;;
  status) status ;;
  help|-h|--help)
    cat <<'TXT'
./run.sh                 unlock if needed, then start the app
./run.sh unlock          decrypt code + data, run setup (models, voice)
./run.sh seal            encrypt code + data for committing
./run.sh status          sealed? post-quantum key? unlocked?
TXT
    if [ -f docs/README.md ]; then
      cat <<'TXT'

Once unlocked:
node server.js                    serve the app
node server.js pack [--all]       encrypt new media (./run.sh seal does this)
node server.js resolve            populate media/ from the manifest
node server.js pq-audit           which encrypted copies are post-quantum
./scripts/setup.sh                refresh everything from the sealed copies
./scripts/rekey.sh                move to a new post-quantum key

Full documentation: docs/README.md  (node server.js help for every command)
TXT
    else
      echo; echo "Unlock to see the full documentation (docs/README.md)."
    fi ;;
  *)      echo "usage: ./run.sh [start|unlock [--force]|seal [--force]|status|help]"; exit 2 ;;
esac
