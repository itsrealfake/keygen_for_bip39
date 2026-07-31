#!/usr/bin/env bash
#
# record_rolls.sh — interactive dice-roll recorder with a live entropy meter.
#
# Usage:
#   ./record_rolls.sh [output-file]        (default: ./dice_results.txt)
#
# Type each roll (1-6) as you throw the dice, then press Enter.
# Commands while recording:
#   u = undo last roll     q = finish and save
# Pasting a line of digits (e.g. "123456") records all of them at once.
# Re-run with the same file to resume where you left off.
#
# File format: one digit per line. keygen.sh strips whitespace, so the
# format does not affect the resulting seed.
#
set -euo pipefail

FILE=${1:-dice_results.txt}
TARGET=99        # rolls for 256 bits of entropy (24-word seed)
PAR_TARGET=100   # Arman the Parman's recommended roll count

rolls=""

load_existing() {
  if [[ ! -f $FILE ]]; then return 0; fi
  rolls=$(tr -d '[:space:]' < "$FILE")
  if [[ -z $rolls ]]; then return 0; fi
  local bad
  bad=$(printf '%s' "$rolls" | tr -d '1-6')
  if [[ -n $bad ]]; then
    echo "ERROR: '$FILE' contains invalid character '${bad:0:1}'." >&2
    echo "       Only digits 1-6 are valid. Fix or delete the file first." >&2
    exit 2
  fi
  echo "Resuming: found ${#rolls} rolls already recorded in '$FILE'."
}

save() {
  if [[ -n $rolls ]]; then
    printf '%s\n' "$rolls" | fold -w 1 > "$FILE"
  else
    : > "$FILE"
  fi
}

bits() {
  awk -v n="${#rolls}" 'BEGIN{printf "%d", 2.585*n}'
}

meter() {
  local n=${#rolls} b filled i bar=""
  b=$(bits)
  filled=$(( n * 20 / PAR_TARGET ))
  if (( filled > 20 )); then filled=20; fi
  for (( i=0; i<20; i++ )); do
    if (( i < filled )); then bar+="#"; else bar+="-"; fi
  done
  printf '[%s] %3d rolls | ~%d bits of entropy\n' "$bar" "$n" "$b"
}

finish() {
  local n=${#rolls}
  echo
  meter
  save
  echo
  if (( n < 50 )); then
    echo "NOTE: $n rolls is below the 50-roll minimum even for a 12-word seed."
  elif (( n < TARGET )); then
    echo "NOTE: $n rolls covers a 12-word seed (50+), but is short of the"
    echo "      $TARGET rolls recommended for a 24-word seed."
  else
    echo "Good: $n rolls meets the $TARGET-roll (256-bit) target for a 24-word seed."
  fi
  # Distribution caution (mirrors the Coldcard's on-device >30% check).
  awk -v s="$rolls" 'BEGIN{
    n=length(s); if(n<10) exit 0;
    for(i=1;i<=n;i++){ cnt[substr(s,i,1)]++ }
    for(k in cnt){
      if(cnt[k]/n > 0.30){
        printf "CAUTION: \"%s\" came up %.0f%% of the time; real dice rarely do that.\n", k, cnt[k]*100/n;
        printf "         Double-check that you recorded the rolls honestly.\n";
      }
    }
  }'
  cat <<EOF

Saved $n rolls to: $FILE

Note: keygen.sh will REQUIRE a BIP-39 passphrase — typed twice, hidden,
never stored. Decide on a strong one before you run it (4+ random words
or 16+ characters), and back it up separately from the seed words.

Next steps (offline machine):
  ./keygen.sh "$FILE"
Then validate the output on a second machine or on your Coldcard.
Full walkthrough: README.md (steps 4-7).
EOF
}

main() {
  load_existing
  echo "Record each die roll as you throw it: one digit (1-6), then Enter."
  echo "Commands: u = undo last roll, q = finish and save."
  if (( ${#rolls} > 0 )); then meter; fi

  local line clean
  while true; do
    printf 'Roll %d (1-6/u/q): ' "$(( ${#rolls} + 1 ))"
    if ! IFS= read -r line; then
      echo
      echo "(end of input)"
      finish
      break
    fi
    clean=$(printf '%s' "$line" | tr -d '[:space:]')
    case $clean in
      "")
        ;;
      q|Q)
        finish
        break
        ;;
      u|U)
        if (( ${#rolls} > 0 )); then
          rolls=${rolls%?}
          save
          echo "Undone. ${#rolls} rolls remain."
          meter
        else
          echo "Nothing to undo."
        fi
        ;;
      *[^1-6]*)
        echo "Ignored '$line' — only digits 1-6, u or q."
        ;;
      *)
        rolls+=$clean
        save
        meter
        case ${#rolls} in
          50)
            echo "  -> 128 bits: minimum reached for a 12-word seed." ;;
          99)
            echo "  -> 256 bits: 24-word target reached. More rolls = more margin." ;;
          100)
            echo "  -> 100 rolls (Parman's recommended count). q to finish, or keep rolling." ;;
        esac
        ;;
    esac
  done
}

main "$@"
