#!/usr/bin/env bash
#
# precheck.sh — verify this machine has everything the toolkit needs.
# Read-only: it installs nothing and changes nothing.
#
# Usage: ./precheck.sh
#
set -uo pipefail

cd -- "$(dirname -- "$0")"

ok=0
missing=0

pass() { printf '  [ OK ] %s\n' "$1"; ok=$((ok+1)); }
bad()  { printf '  [FAIL] %s\n' "$1"; missing=$((missing+1)); }
hint() { printf '         -> %s\n' "$1"; }

# Official SHA256 of the BIP39 english.txt wordlist (bitcoin/bips repo).
WORDLIST_HASH="2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
# sha256("123456") — functional proof for the hashing backend.
KAT="8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"

echo "Dice Keygen pre-flight check"
echo "============================"
printf 'system: '; uname -srm
echo

echo "1. Shell"
if (( BASH_VERSINFO[0] >= 3 )); then
  pass "bash $BASH_VERSION"
else
  bad "bash is too old ($BASH_VERSION)"
fi
echo

echo "2. Standard tools"
for t in tr sed awk grep wc fold cut head tail od uname; do
  if command -v "$t" >/dev/null 2>&1; then
    pass "$t"
  else
    bad "$t not found"
    hint "Debian/Ubuntu: sudo apt install coreutils gawk — macOS: already installed"
  fi
done
echo

echo "3. SHA-256 backend (functional test)"
backend=""
for c in "sha256sum" "shasum -a 256" "openssl dgst -sha256"; do
  got=$(printf '123456' | $c 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n 1)
  if [[ $got == "$KAT" ]]; then
    backend=$c
    break
  fi
done
if [[ -n $backend ]]; then
  pass "working backend: $backend"
else
  bad "no working SHA-256 tool (tried sha256sum, shasum, openssl)"
  hint "Debian/Ubuntu: sudo apt install coreutils — macOS: shasum and openssl are preinstalled"
fi
if command -v xxd >/dev/null 2>&1; then
  pass "xxd (hex decoding)"
else
  pass "xxd absent — built-in printf fallback will be used instead"
fi
echo

echo "4. BIP39 wordlist (english.txt)"
if [[ ! -r english.txt ]]; then
  bad "english.txt not found next to precheck.sh"
else
  lines=$(wc -l < english.txt | tr -d ' ')
  if [[ $lines == "2048" ]]; then
    pass "2048 words present"
  else
    bad "expected 2048 words, found $lines"
  fi
  if [[ -n $backend ]]; then
    whash=$($backend english.txt | grep -oE '[0-9a-f]{64}' | head -n 1)
    if [[ $whash == "$WORDLIST_HASH" ]]; then
      pass "wordlist checksum matches the official BIP39 list"
    else
      bad "wordlist checksum mismatch ($whash)"
      hint "re-download english.txt from the bitcoin/bips repository"
    fi
  fi
fi
echo

echo "5. Scripts"
for s in keygen.sh record_rolls.sh; do
  if [[ -x $s ]]; then
    pass "$s is executable"
  elif [[ -f $s ]]; then
    bad "$s exists but is not executable"
    hint "run: chmod +x $s"
  else
    bad "$s not found"
  fi
done
echo

echo "6. Passphrase derivation (PBKDF2 backend)"
if command -v perl >/dev/null 2>&1 \
   && perl -MDigest::SHA=hmac_sha512 -MUnicode::Normalize=NFKD -MEncode -e '1' >/dev/null 2>&1; then
  pass "perl with its core crypto modules (Digest::SHA, Unicode::Normalize, Encode)"
elif command -v openssl >/dev/null 2>&1; then
  pass "openssl found — PBKDF2 fallback path (slow; passphrases limited to ASCII)"
  hint "install perl for the fast path and full-Unicode passphrases"
else
  bad "no PBKDF2 backend: keygen.sh needs perl (core modules) or openssl"
  hint "macOS: perl and openssl are preinstalled — Debian/Ubuntu: sudo apt install perl"
fi
echo

echo "7. Wallet fingerprint (XFP) support"
if command -v openssl >/dev/null 2>&1; then
  # secp256k1 generator point: DER-wrapped privkey=1 must give this pubkey.
  derhex="302e02010104200000000000000000000000000000000000000000000000000000000000000001a00706052b8104000a"
  if command -v xxd >/dev/null 2>&1; then
    g=$(printf '%s' "$derhex" | xxd -r -p \
        | openssl ec -inform DER -pubout -outform DER -conv_form compressed 2>/dev/null \
        | tail -c 33 | od -An -v -tx1 | tr -d ' \n')
  else
    g=$(printf '%b' "$(printf '%s' "$derhex" | sed 's/../\\x&/g')" \
        | openssl ec -inform DER -pubout -outform DER -conv_form compressed 2>/dev/null \
        | tail -c 33 | od -An -v -tx1 | tr -d ' \n')
  fi
  if [[ $g == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" ]]; then
    pass "openssl secp256k1 EC math (generator-point test)"
  else
    bad "openssl cannot derive secp256k1 public keys (needed for the fingerprint)"
  fi
  r=$(printf '' | openssl dgst -ripemd160 2>/dev/null | grep -oE '[0-9a-f]{40}' | head -n 1)
  r2=$(printf '' | openssl dgst -provider legacy -provider default -ripemd160 2>/dev/null | grep -oE '[0-9a-f]{40}' | head -n 1)
  if [[ $r == "9c1185a5c5e9fc54612808977ee8f548b2258d31" || $r2 == "9c1185a5c5e9fc54612808977ee8f548b2258d31" ]]; then
    pass "openssl RIPEMD160 (HASH160 fingerprint step)"
  else
    bad "openssl lacks a working RIPEMD160 (needed for the fingerprint)"
    hint "OpenSSL 3.x: RIPEMD160 lives in the legacy provider (keygen.sh tries both)"
  fi
else
  bad "openssl not found — needed for fingerprint (XFP) computation"
fi
echo

if (( missing == 0 )); then
  echo "RESULT: all checks passed ($ok)."
  echo
  echo "Try the practice run now:"
  echo "  ./keygen.sh sample_input_rolls.txt"
  exit 0
else
  echo "RESULT: $missing check(s) failed. Fix the items above, then re-run ./precheck.sh"
  exit 1
fi
