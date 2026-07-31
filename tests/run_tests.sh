#!/usr/bin/env bash
#
# run_tests.sh — validation suite for the dice keygen toolkit.
#
# Every test defends an observable contract against an external ground truth:
#   - Coinkite's published dice vector (coldcard.com/docs/verifying-dice-roll-math)
#     rolls "123456" -> hash 8d96...6c92 -> 24 words "mirror ... garment"
#   - Coinkite's 12-word variant (rolls12.py): same rolls -> "... owner"
#   - The official BIP39 test vectors (trezor/python-mnemonic vectors.json)
#   - SHA-256 known answers published by NIST/Coinkite
#
# Run from anywhere:  ./tests/run_tests.sh
#
set -uo pipefail
cd -- "$(dirname -- "$0")/.."

PASS=0
FAIL=0

t_ok()   { PASS=$((PASS+1)); printf 'ok   %2d - %s\n' "$((PASS+FAIL))" "$1"; }
t_fail() { FAIL=$((FAIL+1)); printf 'FAIL %2d - %s\n' "$((PASS+FAIL))" "$1";
         if [[ -n ${2:-} ]]; then printf '     %s\n' "$2"; fi; }

# check <name> <expected> <actual>
check() {
  if [[ $2 == "$3" ]]; then t_ok "$1"; else t_fail "$1" "expected: $2
     actual:   $3"; fi
}

# check_rc <name> <expected rc> <actual rc>
check_rc() { check "$1" "$2" "$3"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Extract "N: word" lines from keygen output into a single space-separated string.
words_of() { awk '/^ *[0-9]+: /{printf "%s%s", (n++?" ":""), $2}'; }

COLD24="mirror reject rookie talk pudding throw happy era myth already payment own sentence push head sting video explain letter bomb casual hotel rather garment"
COLD12="mirror reject rookie talk pudding throw happy era myth already payment owner"
HASH123456="8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"
SAMPLE_HASH="e56403e8522ddeae1b44a1e8148b1ba4d3b4c626ccf20980056eedcc7e0c0f35"
ZERO32_SHA="66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"

printf '123456' > "$TMP/rolls6.txt"

echo "--- keygen.sh: Coinkite published vectors ---"

out=$(./keygen.sh "$TMP/rolls6.txt")
check "T1 rolls '123456' -> Coinkite 24 words" "$COLD24" "$(printf '%s' "$out" | words_of)"
check "T2 printed hash matches Coinkite docs" "$HASH123456" \
      "$(printf '%s' "$out" | grep -oE '[0-9a-f]{64}' | head -n 1)"

out12=$(./keygen.sh --12 "$TMP/rolls6.txt")
check "T3 rolls '123456' -> Coinkite 12 words" "$COLD12" "$(printf '%s' "$out12" | words_of)"
check "T4 12-word mode uses 16-byte hash prefix" "8d969eef6ecad3c29a3a629280e686cf" \
      "$(printf '%s' "$out12" | grep -oE '[0-9a-f]{32}' | head -n 1)"

check "T5 short input warns about entropy (rolls.py parity)" "1" \
      "$(printf '%s' "$out" | grep -c 'WARNING: Input is only 15 bits of entropy')"

echo "--- keygen.sh: official BIP39 test vectors (via sourced function) ---"

source ./keygen.sh
detect_sha256
load_wordlist

v() { entropy_hex_to_mnemonic "$1" | tr '\n' ' ' | sed 's/ $//'; }
# Repeating-byte entropies are generated (not hand-typed) to guarantee 32 bytes.
HEX00=$(printf '00%.0s' $(seq 32))
HEX7F=$(printf '7f%.0s' $(seq 32))
HEX80=$(printf '80%.0s' $(seq 32))
HEXFF=$(printf 'ff%.0s' $(seq 32))
check "T6 BIP39 vector: all-zero entropy" \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art" \
  "$(v "$HEX00")"
check "T7 BIP39 vector: 0x7f x32" \
  "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title" \
  "$(v "$HEX7F")"
check "T8 BIP39 vector: 0x80 x32" \
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless" \
  "$(v "$HEX80")"
check "T9 BIP39 vector: 0xff x32" \
  "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote" \
  "$(v "$HEXFF")"
check "T10 BIP39 vector: 68a79eac..." \
  "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length" \
  "$(v 68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c)"

echo "--- keygen.sh: input handling ---"

printf '12 34\n56\r\n' > "$TMP/spaced.txt"
check "T11 whitespace/newlines do not change the result" "$COLD24" \
      "$(./keygen.sh "$TMP/spaced.txt" | words_of)"

printf '123450' > "$TMP/bad0.txt"
./keygen.sh "$TMP/bad0.txt" >/dev/null 2>"$TMP/err0"; rc=$?
check_rc "T12 digit 0 is rejected with rc=2" "2" "$rc"
check "T13 rejection names the bad character" "1" \
      "$(grep -c "invalid character '0'" "$TMP/err0")"

printf '123457' > "$TMP/bad7.txt"
./keygen.sh "$TMP/bad7.txt" >/dev/null 2>&1; rc=$?
check_rc "T14 digit 7 is rejected with rc=2" "2" "$rc"

printf '   \n ' > "$TMP/empty.txt"
./keygen.sh "$TMP/empty.txt" >/dev/null 2>&1; rc=$?
check_rc "T15 whitespace-only file rejected with rc=2" "2" "$rc"

echo "--- sample detection (by content hash, not filename) ---"

cp sample_input_rolls.txt "$TMP/renamed_rolls.txt"
outs=$(./keygen.sh "$TMP/renamed_rolls.txt")
check "T16 sample content triggers big warning even when renamed" "1" \
      "$(printf '%s' "$outs" | grep -c 'PUBLIC SAMPLE INPUT')"
check "T17 sample hash is the embedded constant" "1" \
      "$(printf '%s' "$outs" | grep -c "$SAMPLE_HASH")"

echo "--- hex->bytes fallback path (no xxd) ---"

fb=$(printf '%b' "$(printf '%s' '0000000000000000000000000000000000000000000000000000000000000000' | sed 's/../\\x&/g')" \
     | sha256_hex)
check "T18 printf-based byte decoding matches sha256(32 x 0x00)" "$ZERO32_SHA" "$fb"

echo "--- record_rolls.sh ---"

printf '3\n1\n4\n1\n5\n4\n2\n6\n5\n3\nq\n' > "$TMP/in1"
./record_rolls.sh "$TMP/rr.txt" < "$TMP/in1" > "$TMP/rrout1"
check "T19 ten rolls recorded, one per line" "10" "$(wc -l < "$TMP/rr.txt" | tr -d ' ')"
check "T20 recorded content matches input order" "3141542653" \
      "$(tr -d '[:space:]' < "$TMP/rr.txt")"
check "T21 entropy meter shown per roll and at finish" "11" "$(grep -c 'bits of entropy' "$TMP/rrout1")"

printf '5\nu\nq\n' > "$TMP/in2"
./record_rolls.sh "$TMP/rr.txt" < "$TMP/in2" > "$TMP/rrout2"
check "T22 resume detected existing rolls" "1" "$(grep -c 'Resuming: found 10 rolls' "$TMP/rrout2")"
check "T23 undo removes the just-added roll" "3141542653" \
      "$(tr -d '[:space:]' < "$TMP/rr.txt")"

printf '123456\nq\n' > "$TMP/in3"
./record_rolls.sh "$TMP/rr.txt" < "$TMP/in3" >/dev/null
check "T24 pasted digit lines record all digits" "3141542653123456" \
      "$(tr -d '[:space:]' < "$TMP/rr.txt")"

printf '0\nq\n' > "$TMP/in4"
./record_rolls.sh "$TMP/rr2.txt" < "$TMP/in4" > "$TMP/rrout4"
check "T25 invalid roll input is ignored, not recorded" "0" \
      "$(tr -d '[:space:]' < "$TMP/rr2.txt" | wc -c | tr -d ' ')"
check "T26 invalid input produces a hint" "1" "$(grep -c "Ignored '0'" "$TMP/rrout4")"

echo "--- end-to-end (record -> keygen) ---"

DIGITS=$(printf '654321%.0s' $(seq 16))6543   # exactly 100 valid dice digits
if [[ ${#DIGITS} -ne 100 ]]; then t_fail "fixture sanity" "DIGITS has ${#DIGITS} chars, want 100"; fi
{ printf '%s\n' "$DIGITS"; printf 'q\n'; } | ./record_rolls.sh "$TMP/e2e.txt" > /dev/null
oute=$(./keygen.sh "$TMP/e2e.txt")
check "T27 end-to-end hash matches independently computed sha256" \
      "$(printf '%s' "$DIGITS" | sha256_hex)" \
      "$(printf '%s' "$oute" | grep -oE '[0-9a-f]{64}' | head -n 1)"
check "T28 end-to-end yields 24 numbered words" "24" \
      "$(printf '%s' "$oute" | awk '/^ *[0-9]+: /{n++} END{print n}')"
check "T29 no entropy warning at 100 rolls" "0" \
      "$(printf '%s' "$oute" | grep -c 'WARNING: Input is only')"

echo "--- precheck.sh ---"

./precheck.sh > "$TMP/pre.out" 2>&1; rc=$?
check_rc "T30 precheck passes on this machine" "0" "$rc"

echo
echo "================================"
echo "PASS: $PASS   FAIL: $FAIL"
if (( FAIL > 0 )); then exit 1; fi
echo "All tests passed."
exit 0
