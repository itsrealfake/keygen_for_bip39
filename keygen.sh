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
# After the words are printed the script REQUIRES a BIP-39 passphrase
# (typed twice, hidden, never stored) and derives the wallet seed per the
# spec:  seed = PBKDF2-HMAC-SHA512(words, "mnemonic" + passphrase, 2048
# rounds, 64 bytes). The passphrase changes the seed, never the words, so
# the words still match a Coldcard doing the same dice rolls; the same
# passphrase is then applied on the device (or in Sparrow) and the wallet
# fingerprint (XFP) provides the end-to-end cross-check.
#
# Requirements: bash, one SHA-256 tool (sha256sum | shasum | openssl),
# standard coreutils (tr, sed, awk, grep, wc), and either perl (core
# modules only: Digest::SHA, Unicode::Normalize, Encode — the fast path)
# or openssl (fallback PBKDF2 loop; ASCII passphrases only).
# No Python. No network.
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

# Official BIP-39 seed-derivation vector (trezor/python-mnemonic
# vectors.json): 32 x 0x00 entropy -> "abandon"*23 + "art", passphrase
# "TREZOR" -> this 64-byte seed. Used as the perl-path startup self-test.
readonly KAT_VEC_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
readonly KAT_VEC_PASSPHRASE="TREZOR"
readonly KAT_PBKDF2="bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"

# Published HMAC-SHA512 test value (key="key", msg="The quick brown fox
# jumps over the lazy dog"). Used as the openssl-fallback startup self-test.
readonly KAT_HMAC="b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"

# Whole BIP-39 seed derivation in ONE perl process, core modules only:
# password = NFKD(mnemonic), salt = "mnemonic" + NFKD(passphrase),
# 2048 rounds of HMAC-SHA512, 64-byte output. Inputs arrive
# length-prefixed on stdin ("<mlen> <plen>\n<raw mnemonic><raw passphrase>")
# so spaces, UTF-8, and trailing whitespace all survive intact.
readonly PBKDF2_PERL='use Digest::SHA qw(hmac_sha512);
use Unicode::Normalize qw(NFKD);
use Encode qw(decode encode);
binmode STDIN;
my $h = <STDIN>; chomp $h; my ($ml, $pl) = split / /, $h;
read STDIN, my $mn, $ml; read STDIN, my $pp, $pl;
my $P = encode("UTF-8", NFKD(decode("UTF-8", $mn)));
my $S = "mnemonic" . encode("UTF-8", NFKD(decode("UTF-8", $pp)));
my $U = hmac_sha512($S . pack("N", 1), $P); my $T = $U;
for (2..2048) { $U = hmac_sha512($U, $P); $T ^= $U; }
print unpack("H*", $T);'

# BIP-32 master fingerprint (XFP) known answers.
# "abandon"*11 + "about" with an EMPTY passphrase -> published master XFP
# 73c5da0a (a fixture used by bitcoinjs/electrum test suites; verified here
# by independent re-derivation). Full-chain self-test on the perl path.
readonly KAT_VEC12_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
readonly KAT_XFP="73c5da0a"
# secp256k1 generator point: privkey = 1 -> this compressed pubkey (universal).
readonly KAT_EC_G="0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
# ripemd160("") — the published empty-message digest.
readonly KAT_RIPEMD_EMPTY="9c1185a5c5e9fc54612808977ee8f548b2258d31"

SHA256_TOOL=""
PBKDF2_BACKEND=""
RIPEMD160_TOOL=""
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

# $1 = hex string -> the bytes it encodes, on stdout.
hex_to_bytes() {
  local hex=$1
  if command -v xxd >/dev/null 2>&1; then
    printf '%s' "$hex" | xxd -r -p
  else
    # Fallback without xxd: expand to \xHH escapes and emit bytes.
    printf '%b' "$(printf '%s' "$hex" | sed 's/../\\x&/g')"
  fi
}

# $1 = hex string -> sha256 of the BYTES it encodes.
sha256_hex_bytes() {
  hex_to_bytes "$1" | sha256_hex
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

# $1, $2 = equal-length hex strings -> bytewise XOR as hex.
# Chunked at 8 hex digits (32 bits) so bash's signed arithmetic is safe.
xor_hex() {
  local a=$1 b=$2 out="" i
  for (( i=0; i<${#a}; i+=8 )); do
    out+=$(printf '%08x' $(( 16#${a:i:8} ^ 16#${b:i:8} )))
  done
  printf '%s' "$out"
}

# Pick a PBKDF2 backend: perl (one process, full Unicode/NFKD) preferred;
# openssl (2048 subprocess rounds, ASCII-only) as the fallback.
detect_pbkdf2() {
  if command -v perl >/dev/null 2>&1 \
     && perl -MDigest::SHA=hmac_sha512 -MUnicode::Normalize=NFKD -MEncode -e '1' >/dev/null 2>&1; then
    PBKDF2_BACKEND="perl"
  elif command -v openssl >/dev/null 2>&1; then
    PBKDF2_BACKEND="openssl"
    echo "NOTE: perl not found — using the openssl PBKDF2 fallback" >&2
    echo "      (slow: ~2048 HMAC rounds; passphrases limited to ASCII)." >&2
  else
    echo "ERROR: no PBKDF2 backend. Need perl (core modules" >&2
    echo "       Digest::SHA/Unicode::Normalize/Encode) or openssl." >&2
    exit 1
  fi
}

# Fail loudly before touching key material if the backend misbehaves.
selftest_pbkdf2() {
  local got
  case $PBKDF2_BACKEND in
    perl)
      got=$(bip39_seed "$KAT_VEC_MNEMONIC" "$KAT_VEC_PASSPHRASE")
      if [[ $got != "$KAT_PBKDF2" ]]; then
        echo "FATAL: PBKDF2 backend failed self-test (official BIP-39 vector)." >&2
        echo "       expected $KAT_PBKDF2, got $got" >&2
        exit 1
      fi
      ;;
    openssl)
      got=$(printf '%s' 'The quick brown fox jumps over the lazy dog' \
            | openssl dgst -sha512 -hmac key | grep -oE '[0-9a-f]{128}')
      if [[ $got != "$KAT_HMAC" ]]; then
        echo "FATAL: HMAC-SHA512 backend failed self-test." >&2
        echo "       expected $KAT_HMAC, got $got" >&2
        exit 1
      fi
      ;;
  esac
}

# $1 = mnemonic (words joined by single spaces), $2 = passphrase.
# Prints the 64-byte BIP-39 seed as 128 hex chars (NFKD per spec).
bip39_seed() {
  local mnemonic=$1 passphrase=$2
  case $PBKDF2_BACKEND in
    perl)
      local mlen plen
      mlen=$(printf '%s' "$mnemonic" | wc -c | tr -d ' ')
      plen=$(printf '%s' "$passphrase" | wc -c | tr -d ' ')
      { printf '%s %s\n' "$mlen" "$plen"; printf '%s%s' "$mnemonic" "$passphrase"; } \
        | perl -e "$PBKDF2_PERL"
      ;;
    openssl)
      # No perl: restrict to ASCII (NFKD is the identity there) and compose
      # PBKDF2 from openssl HMAC-SHA512 calls. The mnemonic appears as the
      # -hmac argument of short-lived processes; acceptable only on the
      # offline, single-user machine this toolkit is designed for.
      if printf '%s' "$passphrase" | LC_ALL=C grep -q '[^ -~]'; then
        echo "ERROR: non-ASCII passphrases need perl (NFKD is required by BIP-39)." >&2
        return 1
      fi
      local P=$mnemonic S="mnemonic$passphrase" U T i
      U=$( { printf '%s' "$S"; printf '\x00\x00\x00\x01'; } \
           | openssl dgst -sha512 -hmac "$P" | grep -oE '[0-9a-f]{128}' )
      T=$U
      for (( i=2; i<=2048; i++ )); do
        U=$( hex_to_bytes "$U" | openssl dgst -sha512 -hmac "$P" | grep -oE '[0-9a-f]{128}' )
        T=$(xor_hex "$T" "$U")
      done
      printf '%s' "$T"
      ;;
    *)
      echo "ERROR: no PBKDF2 backend selected (run detect_pbkdf2 first)." >&2
      return 1
      ;;
  esac
}

# $1 = 32-byte private key (hex) -> compressed secp256k1 public key (hex).
# Feeds openssl the scalar DER-wrapped: SEQ(int=1, OCTET STRING=key, [0]=curve OID).
secp256k1_pubkey_hex() {
  hex_to_bytes "302e0201010420${1}a00706052b8104000a" \
    | openssl ec -inform DER -pubout -outform DER -conv_form compressed 2>/dev/null \
    | tail -c 33 | od -An -v -tx1 | tr -d ' \n'
}

# stdin (bytes) -> ripemd160 hex.
ripemd160_hex() {
  # Intentional word-splitting: the variable may carry provider arguments.
  $RIPEMD160_TOOL | grep -oE '[0-9a-f]{40}' | head -n 1
}

# The XFP stage needs openssl twice: for the EC point math and for RIPEMD160
# (OpenSSL >= 3 keeps RIPEMD in the legacy provider). Probe both, with known
# answers, before any key material exists.
detect_xfp() {
  if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: fingerprint (XFP) computation needs openssl." >&2
    exit 1
  fi
  local g r
  g=$(secp256k1_pubkey_hex "0000000000000000000000000000000000000000000000000000000000000001")
  if [[ $g != "$KAT_EC_G" ]]; then
    echo "FATAL: openssl failed the secp256k1 self-test (generator point)." >&2
    echo "       expected $KAT_EC_G, got ${g:-nothing}" >&2
    exit 1
  fi
  r=$(printf '' | openssl dgst -ripemd160 2>/dev/null | grep -oE '[0-9a-f]{40}' | head -n 1)
  if [[ $r == "$KAT_RIPEMD_EMPTY" ]]; then
    RIPEMD160_TOOL="openssl dgst -ripemd160"
  else
    r=$(printf '' | openssl dgst -provider legacy -provider default -ripemd160 2>/dev/null | grep -oE '[0-9a-f]{40}' | head -n 1)
    if [[ $r == "$KAT_RIPEMD_EMPTY" ]]; then
      RIPEMD160_TOOL="openssl dgst -provider legacy -provider default -ripemd160"
    else
      echo "FATAL: no working RIPEMD160 (tried openssl default and legacy provider)." >&2
      exit 1
    fi
  fi
}

# $1 = 64-byte seed (hex) -> 8-char BIP-32 master fingerprint (XFP).
# master privkey = HMAC-SHA512(key="Bitcoin seed", data=seed)[0:32]
# XFP = first 4 bytes of HASH160(compressed master public key).
xfp_of_seed() {
  local seedhex=$1 I priv pub hash160
  I=$(hex_to_bytes "$seedhex" | openssl dgst -sha512 -hmac "Bitcoin seed" | grep -oE '[0-9a-f]{128}')
  priv=${I:0:64}
  pub=$(secp256k1_pubkey_hex "$priv")
  hash160=$(hex_to_bytes "$(hex_to_bytes "$pub" | sha256_hex)" | ripemd160_hex)
  printf '%s' "${hash160:0:8}"
}

# Full-chain XFP KAT on the perl path (instant there). The EC and RIPEMD
# known answers already ran inside detect_xfp for every setup; the
# openssl-PBKDF2 fallback skips this one to dodge a second 2048-round
# startup derivation — the test suite pins the full chain instead.
selftest_xfp() {
  if [[ $PBKDF2_BACKEND == "perl" ]]; then
    local got
    got=$(xfp_of_seed "$(bip39_seed "$KAT_VEC12_MNEMONIC" '')")
    if [[ $got != "$KAT_XFP" ]]; then
      echo "FATAL: fingerprint pipeline failed self-test (BIP-32 fixture)." >&2
      echo "       expected $KAT_XFP, got $got" >&2
      exit 1
    fi
  fi
}

# Reads a BIP-39 passphrase from stdin (hidden on a terminal): required,
# non-empty, typed twice and matching; up to 3 attempts. Nothing but the
# passphrase goes to stdout; all prompts/warnings go to stderr.
prompt_passphrase() {
  local attempt p1 p2
  for attempt in 1 2 3; do
    if ! IFS= read -r -s -p "BIP-39 passphrase (required, hidden): " p1; then
      echo "ERROR: could not read a passphrase — one is required." >&2
      return 2
    fi
    echo >&2
    if [[ -z $p1 ]]; then
      echo "A passphrase is required (an empty one is no second secret). Try again." >&2
      continue
    fi
    if ! IFS= read -r -s -p "Confirm passphrase: " p2; then
      echo "ERROR: could not read the confirmation." >&2
      return 2
    fi
    echo >&2
    if [[ $p1 == "$p2" ]]; then
      if (( ${#p1} < 8 )); then
        echo "WARNING: passphrase is only ${#p1} characters. A short passphrase is" >&2
        echo "         brute-forceable if the words ever leak; prefer 4+ random" >&2
        echo "         words or 16+ characters." >&2
      fi
      printf '%s' "$p1"
      return 0
    fi
    echo "Passphrases did not match (attempt $attempt of 3)." >&2
  done
  echo "ERROR: passphrase confirmation failed 3 times." >&2
  return 2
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
Then REQUIRES a BIP-39 passphrase (hidden, double-entry) and prints the
derived 512-bit wallet seed: PBKDF2-HMAC-SHA512(words, "mnemonic" +
passphrase, 2048 rounds). The passphrase changes the seed, never the
words. Back up the words and the passphrase separately.
Finally prints the BIP-32 master fingerprint (XFP) of the resulting
wallet, for direct comparison with Coldcard and Sparrow displays.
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
  detect_pbkdf2
  selftest_pbkdf2
  detect_xfp
  selftest_xfp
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

  local mnemonic
  mnemonic=$(entropy_hex_to_mnemonic "$entropy" | tr '\n' ' ' | sed 's/ $//')

  local i=1 w
  for w in $mnemonic; do
    printf '%4d: %s\n' "$i" "$w"
    i=$((i+1))
  done

  printf '\nSeed words (single line):\n%s\n\n' "$mnemonic"

  # BIP-39 passphrase stage (required). The words above do NOT depend on
  # it; the derived seed does. Same rolls + same passphrase anywhere must
  # give the same seed and wallet.
  local passphrase seed xfp
  passphrase=$(prompt_passphrase)
  if [[ $PBKDF2_BACKEND == "openssl" ]]; then
    echo "Deriving seed via the openssl fallback (~2048 rounds; please wait)..." >&2
  fi
  seed=$(bip39_seed "$mnemonic" "$passphrase")
  unset passphrase
  xfp=$(xfp_of_seed "$seed")

  printf 'BIP39 seed (with your passphrase; PBKDF2-HMAC-SHA512, 2048 rounds):\n%s\n' "$seed"
  unset seed
  printf 'Wallet fingerprint (master XFP): %s\n' "$(printf '%s' "$xfp" | tr 'a-f' 'A-F')"
  printf '  (this 8-hex ID must match what Coldcard and Sparrow show for THESE words+passphrase)\n'
  unset xfp

  cat <<EOF
----------------------------------------------------------------
Rolls processed: $n (~$bits bits of entropy) -> $nwords words + passphrase

You now hold TWO secrets. Back them up on separate papers, in separate
places; either alone cannot reach the funds:
  - the $nwords words (identical with or without a passphrase)
  - the BIP39 passphrase you just entered (it IS part of the key)

Next steps:
  1. VALIDATE on a second offline machine: run this script there with the
     same rolls and passphrase; hash, all $nwords words, and the seed MUST
     match exactly.
  2. Coldcard owners: enter the same rolls on the device (New Seed Words ->
     Advanced -> $nwords Word Dice Roll); hash and words MUST match. Then
     apply the same passphrase (Passphrase menu -> Edit Phrase -> Apply):
     the XFP shown MUST equal the fingerprint printed above.
     Gotcha: if the words are loaded as a TEMPORARY seed, press 2 at the
     Apply prompt -- plain Apply targets the master seed, a DIFFERENT wallet.
  3. Sparrow on this offline device can cross-check: import the words with
     the passphrase; its master fingerprint MUST equal the printed XFP.
  4. Full walkthrough and migration guide: README.md (steps 5-7).
EOF
}

if [[ "${BASH_SOURCE[0]:-}" == "${0}" ]]; then
  main "$@"
fi
