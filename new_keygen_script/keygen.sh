#!/usr/bin/env bash
#
# keygen.sh — turn physical dice rolls into BIP39 seed words.
#
# Implements the exact algorithm Coinkite published for the Coldcard
# "dice roll" seed feature
# (https://coldcard.com/docs/verifying-dice-roll-math):
#
#     seed value = SHA256(dice rolls as an ASCII string of digits 1-6)
#     24 words   = BIP39 mnemonic of those 32 bytes
#     12 words   = BIP39 mnemonic of the first 16 bytes of the same hash
#
# Because the algorithm is identical, entering the same rolls into a
# Coldcard (New Seed Words -> Advanced -> 24 Word Dice Roll) MUST show the
# same hash and produce the same words. That is the primary cross-check
# this tool is built around; see README.md for the full validation flow.
#
# Usage:
#   ./keygen.sh [--12|--24] <rolls-file>
#
# The rolls file may contain whitespace (spaces, newlines, CR); it is
# stripped before processing. Any other character aborts with an error.
#
# Requirements: bash, one SHA-256 tool (sha256sum | shasum | openssl),
# standard coreutils (tr, sed, awk, grep, wc). No Python. No network.
#
# This file can also be *sourced* by the test suite to exercise
# entropy_hex_to_mnemonic() directly against the official BIP39 vectors.
#

# SHA256 of the public sample rolls shipped in sample_input_rolls.txt.
# Detection is content-based: renaming the file does not bypass the warning.
readonly SAMPLE_HASH="e56403e8522ddeae1b44a1e8148b1ba4d3b4c626ccf20980056eedcc7e0c0f35"

# Known-answer vectors used to self-test the SHA-256 backend on every run.
#   sha256("123456")        — published in the Coinkite docs
#   sha256(32 x 0x00 byte)  — exercises the hex->bytes decoding path
readonly KAT_ASCII="8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"
readonly KAT_BYTES="66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"

SHA256_TOOL=""
declare -a WL=()

script_dir() {
  cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd
}

# Pick the first available SHA-256 implementation.
detect_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    SHA256_TOOL="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    SHA256_TOOL="shasum -a 256"
  elif command -v openssl >/dev/null 2>&1; then
    SHA256_TOOL="openssl dgst -sha256"
  else
    echo "ERROR: no SHA-256 tool found. Install one of: sha256sum (coreutils)," >&2
    echo "       shasum (perl, preinstalled on macOS), or openssl." >&2
    exit 1
  fi
}

# stdin (ASCII) -> lowercase hex digest on stdout.
# Output formats differ ("hash  -", "hash  -", "SHA2-256(stdin)= hash"),
# so the digest is extracted by pattern, not field position.
sha256_hex() {
  # Intentional word-splitting of $SHA256_TOOL (it may carry arguments).
  $SHA256_TOOL | grep -oE '[0-9a-f]{64}' | head -n 1
}

# $1 = hex string -> sha256 of the BYTES it encodes.
sha256_hex_bytes() {
  local hex=$1
  if command -v xxd >/dev/null 2>&1; then
    printf '%s' "$hex" | xxd -r -p | sha256_hex
  else
    # Fallback without xxd: expand to \xHH escapes and emit bytes.
    printf '%b' "$(printf '%s' "$hex" | sed 's/../\\x&/g')" | sha256_hex
  fi
}

# Fail loudly before touching key material if the backend misbehaves.
selftest_sha256() {
  local got
  got=$(printf '123456' | sha256_hex)
  if [[ $got != "$KAT_ASCII" ]]; then
    echo "FATAL: SHA-256 backend '$SHA256_TOOL' failed self-test (ascii path)." >&2
    echo "       expected $KAT_ASCII, got $got" >&2
    exit 1
  fi
  got=$(sha256_hex_bytes "0000000000000000000000000000000000000000000000000000000000000000")
  if [[ $got != "$KAT_BYTES" ]]; then
    echo "FATAL: SHA-256 backend failed self-test (byte path)." >&2
    echo "       expected $KAT_BYTES, got $got" >&2
    exit 1
  fi
}

# hex string -> binary string ("6f" -> "01101111")
hex_to_bin() {
  local hex=$1 out="" i
  local -a H=(0000 0001 0010 0011 0100 0101 0110 0111
              1000 1001 1010 1011 1100 1101 1110 1111)
  for (( i=0; i<${#hex}; i++ )); do
    out+=${H[$((16#${hex:i:1}))]}
  done
  printf '%s' "$out"
}

load_wordlist() {
  local f=${WORDLIST_FILE:-$(script_dir)/english.txt}
  if [[ ! -r $f ]]; then
    echo "ERROR: BIP39 wordlist not found: $f" >&2
    exit 1
  fi
  WL=()
  local w
  while IFS= read -r w; do
    WL+=("$w")
  done < "$f"
  if [[ ${#WL[@]} -ne 2048 ]]; then
    echo "ERROR: wordlist must contain 2048 words; found ${#WL[@]} in $f" >&2
    exit 1
  fi
}

# $1 = entropy as hex (32 bytes -> 24 words, 16 bytes -> 12 words).
# Prints one word per line. Mirrors Coinkite's rolls.py / rolls12.py.
entropy_hex_to_mnemonic() {
  local hex=$1
  local nbytes=$(( ${#hex} / 2 ))
  local cs_bits=$(( nbytes / 4 ))            # 8 for 32 bytes, 4 for 16 bytes
  local bits combined i group
  bits=$(hex_to_bin "$hex")
  combined="$bits$(hex_to_bin "$(sha256_hex_bytes "$hex")" | cut -c 1-"$cs_bits")"
  for (( i=0; i<${#combined}; i+=11 )); do
    group=${combined:i:11}
    printf '%s\n' "${WL[$((2#$group))]}"
  done
}

usage() {
  cat <<'EOF'
Usage: ./keygen.sh [--12|--24] <rolls-file>

  <rolls-file>  Text file of dice rolls (digits 1-6; whitespace is ignored)
  --24          24-word seed (default; 99+ rolls recommended)
  --12          12-word seed (50+ rolls recommended)

Prints the SHA256 seed value and the BIP39 words, using the same algorithm
as the Coldcard dice-roll feature: same rolls -> same hash -> same words.
EOF
}

main() {
  set -euo pipefail

  local nwords=24 file="" arg
  while (( $# )); do
    arg=$1; shift
    case $arg in
      --12)      nwords=12 ;;
      --24)      nwords=24 ;;
      -h|--help) usage; exit 0 ;;
      -*)        echo "ERROR: unknown option '$arg'" >&2; usage >&2; exit 1 ;;
      *)         file=$arg ;;
    esac
  done

  if [[ -z $file ]]; then
    usage >&2
    exit 1
  fi
  if [[ ! -r $file ]]; then
    echo "ERROR: cannot read '$file'" >&2
    exit 2
  fi

  detect_sha256
  selftest_sha256
  load_wordlist

  # Normalize: strip all whitespace; anything left must be digits 1-6.
  local rolls bad
  rolls=$(tr -d '[:space:]' < "$file")
  if [[ -z $rolls ]]; then
    echo "ERROR: no dice rolls found in '$file'" >&2
    exit 2
  fi
  bad=$(printf '%s' "$rolls" | tr -d '1-6')
  if [[ -n $bad ]]; then
    echo "ERROR: invalid character '${bad:0:1}' in '$file' — only digits 1-6 are valid dice rolls." >&2
    exit 2
  fi

  local n=${#rolls} bits threshold=99
  bits=$(awk -v n="$n" 'BEGIN{printf "%d", 2.585*n}')
  if (( nwords == 12 )); then threshold=50; fi

  local hash entropy
  hash=$(printf '%s' "$rolls" | sha256_hex)
  if (( nwords == 24 )); then
    entropy=$hash
  else
    entropy=${hash:0:32}
  fi

  if [[ $hash == "$SAMPLE_HASH" ]]; then
    cat <<'EOF'

##################################################################
#                                                                #
#    *** PUBLIC SAMPLE INPUT - DO NOT USE FOR REAL FUNDS ***     #
#                                                                #
#    These rolls match sample_input_rolls.txt, which is public   #
#    and known to everyone. Anyone can regenerate this seed.     #
#    Practice with it, but never store value on these words.     #
#                                                                #
##################################################################

EOF
  fi

  # Same layout as Coinkite's rolls.py: hash first, then warnings, then words.
  printf '%s\n\n' "$entropy"

  if (( n < threshold )); then
    printf 'WARNING: Input is only %d bits of entropy\n' "$bits"
    printf '         (%d rolls; use %d+ rolls for a %d-word seed)\n\n' "$n" "$threshold" "$nwords"
  fi

  # Distribution caution, mirroring the Coldcard's on-device >30% check.
  awk -v s="$rolls" 'BEGIN{
    n=length(s); if(n<10) exit 0;
    for(i=1;i<=n;i++){ cnt[substr(s,i,1)]++ }
    for(k in cnt){
      if(cnt[k]/n > 0.30){
        printf "WARNING: \"%s\" appears %.0f%% of the time; real dice rarely do that.\n", k, cnt[k]*100/n;
        printf "         Double-check your recording (the Coldcard flags anything over 30%%).\n\n";
      }
    }
  }'

  local i=1 w
  while IFS= read -r w; do
    printf '%4d: %s\n' "$i" "$w"
    i=$((i+1))
  done < <(entropy_hex_to_mnemonic "$entropy")

  printf '\nSeed words (single line):\n'
  entropy_hex_to_mnemonic "$entropy" | tr '\n' ' ' | sed 's/ $//'
  printf '\n'

  cat <<EOF
----------------------------------------------------------------
Rolls processed: $n (~$bits bits of entropy) -> $nwords words

Next steps:
  1. Write the $nwords words on paper, numbered, in order. Keep them offline.
  2. VALIDATE on a second offline machine: run this script there and
     confirm the hash and all $nwords words match exactly.
  3. Coldcard owners: enter the same rolls on the device
     (New Seed Words -> Advanced -> $nwords Word Dice Roll). The hash shown
     during entry and the final words MUST match what you see here.
  4. Full walkthrough and migration guide: README.md (steps 5-7).
EOF
}

if [[ "${BASH_SOURCE[0]:-}" == "${0}" ]]; then
  main "$@"
fi
