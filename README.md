# Dice Keygen — a new Bitcoin seed from real dice, no trust required

A small, auditable toolkit that turns **physical dice rolls** into a standard
**BIP39 seed phrase** (24 or 12 words) **and the final wallet seed under a
required BIP-39 passphrase**, using the exact algorithm the Coldcard
hardware wallet uses for its own dice feature:

```
seed value = SHA256(your dice rolls as a plain string of digits 1–6)
words      = BIP39 encoding of that hash
seed       = PBKDF2-HMAC-SHA512(words, "mnemonic" + your passphrase, 2048 rounds)
fingerprint = HASH160(secp256k1 master pubkey)[0:4]  (the wallet's XFP ID)
```

Because the algorithm is identical, **your Coldcard becomes an independent
checker**: enter the same rolls on the device and it must show the same hash
and the same words. Nothing here is new cryptography — this is Coinkite's
published method (`coldcard.com/docs/verifying-dice-roll-math`) implemented
with standard Linux/macOS tools (bash + coreutils + a SHA-256 tool).
No Python, no node, no downloads, no network.

## Why this exists

The 2026 Coldcard RNG vulnerability (see `RNG_VULN_ANALYSIS.final.md` in the
parent directory) showed that seeds generated on-device with
*New Wallet → Generate Words* contain far less real entropy than expected —
about **32 bits** on Mk4/Mk5/Q, and **near zero** on Mk3. Seeds made that way
are brute-forceable.

**Seeds made from dice rolls are NOT affected** — the entropy comes from your
hands, not the chip. If your seed was generated on a Coldcard, the safe move
is to create a new seed from dice and migrate your funds to it. This toolkit
walks you through exactly that.

You are affected if your seed was created on the device itself via
*Generate Words*. You are **not** affected if the seed came from dice rolls,
was typed in from elsewhere, or was created on a different wallet. (A strong
BIP39 passphrase on an affected seed also restores practical safety, because
it is secret material outside the weak RNG path — but migrating is cleaner.)

## Safety rules — read before you start

1. **Roll and generate OFFLINE.** Use a machine that is not connected to the
   internet. Ideal: a [Tails](https://tails.boum.org/) USB stick (recommended
   by both Coinkite and Arman the Parman), or any laptop with Wi-Fi/BT off.
2. **The words ARE the money.** Anyone who sees them can take everything.
   Write them on paper. Never photograph them, never type them into a website,
   never store them in the cloud.
3. **Never use the sample file.** `sample_input_rolls.txt` is public practice
   data. The script detects it by content (renaming does not help) and prints
   a large warning if you feed it in.
4. **Validate before migrating.** Step 6 gives you four independent ways to
   confirm the output. Use at least two.
5. Shell history is not a leak vector here by design: your rolls live in a
   file, and the words are only printed to the screen — never typed as
   command arguments. (The Coinkite docs' `history -c` advice applies to
   workflows where secrets are typed on the command line; this toolkit avoids
   that pattern.)
6. **The passphrase is a required second secret.** keygen.sh asks for a
   BIP-39 passphrase on every run — typed twice, hidden, never stored.
   Make it long and random (4+ random words or 16+ characters), write it
   on a **separate** paper kept in a **separate** place, and never store it
   with the words. It cannot be recovered or changed later; losing it loses
   the funds — that is exactly BIP-39's design. The words alone, with no
   passphrase, open a *different, empty* wallet.

## What you need

- A computer running **Linux or macOS** (Windows is not supported).
- At least one ordinary **6-sided die**. A few dice at once is faster.
  Casino dice are nicer but not required — small bias doesn't matter when
  you roll 100 times (Parman's guidance).
- Paper and pen.
- About 15 minutes.

## Step 1 — get the code

```
git clone <this-repo-url>
cd coldcard_research/new_keygen_script
```

Or copy the folder onto a USB stick and carry it to your offline machine.

## Step 2 — check your machine

```
./precheck.sh
```

This verifies your shell, the standard tools, a **working** SHA-256 backend
(it runs a known test vector, not just a presence check), and the integrity
of the bundled BIP39 wordlist against its official checksum. If anything is
missing it tells you exactly what to install. Everything must pass.

## Step 3 — practice run (safe, public data)

```
./keygen.sh sample_input_rolls.txt
```

You will see a big warning box (that's the sample detector working), then:

```
e56403e8522ddeae1b44a1e8148b1ba4d3b4c626ccf20980056eedcc7e0c0f35

   1: tornado
   2: cactus
   3: wheel
   ...
  24: random
```

If your output shows the same hash and the same 24 words (`tornado` …
`random`), your machine runs the toolkit correctly. After the words, the
script asks for a passphrase — type anything twice, it is practice too —
and prints the derived seed. These words are
**practice only — everyone on the internet can regenerate them.**

## Step 4 — roll real dice and record them (offline)

On the offline machine:

```
./record_rolls.sh dice_results.txt
```

Throw your die, type the number, press Enter. Repeat. The tool shows a live
entropy meter, saves after every roll (you can quit and resume later), and
understands `u` (undo last roll) and `q` (finish):

```
Roll 57 (1-6/u/q): 4
[###########---------]  57 rolls | ~147 bits of entropy
```

How many rolls?

| Rolls | Entropy  | Good for                    |
|-------|----------|-----------------------------|
| 50    | 128 bits | minimum, 12-word seed       |
| 99    | 256 bits | full 24-word seed (Coldcard's target) |
| **100** | **258 bits** | **recommended** (Arman the Parman's count) |
| more  | more     | allowed; extra margin       |

Tips: read the dice in a consistent order (e.g. always left-to-right).
If a roll is ambiguous, re-roll it. If the tool warns that one face came up
more than 30% of the time, double-check that you recorded honestly (the
Coldcard shows the same warning).

## Step 5 — generate your seed

```
./keygen.sh dice_results.txt
```

Output: the SHA256 hash of your rolls (the "seed value"), then your numbered
BIP39 words, then a single-line copy. Write the words on paper, numbered,
in order. Twice. Store the papers in two separate safe places.

The script then asks for your **BIP-39 passphrase** (hidden, typed twice,
never stored) and derives the 512-bit wallet seed:
`PBKDF2-HMAC-SHA512(words, "mnemonic" + passphrase, 2048 rounds)`. The
passphrase never changes the words — they still match what a Coldcard
computes from the same rolls — but it **is** part of the key: the wallet is
words+passphrase. Write the passphrase on its own paper, stored apart from
the words. A typo silently yields a valid but *different* wallet, which is
what the double-entry here and the fingerprint check in step 6E guard
against.

Finally the script prints the wallet's **fingerprint (XFP)** — the 8-hex
ID that Coldcard and Sparrow display for the wallet defined by these
words+passphrase. That single short value is enough to prove three
independent implementations agree (step 6E).

For a 12-word seed instead (Coldcard supports both): `./keygen.sh --12 dice_results.txt`

## Step 6 — validate the result (do at least two of these)

**A. Second machine.** Copy the folder and `dice_results.txt` to a different
offline computer (different OS is even better), run steps 2 and 5 there, and
confirm the hash and all 24 words match exactly.

**B. One-liner, zero trust in these scripts.** The hash is plain SHA256 of
the digits. Reproduce it with OS tools alone:

```
printf '%s' "$(tr -d '[:space:]' < dice_results.txt)" | sha256sum      # Linux
printf '%s' "$(tr -d '[:space:]' < dice_results.txt)" | shasum -a 256  # macOS
```

The result must equal the first line of the keygen output. This validates
the hash step using nothing but your OS.

**C. Coldcard, on-device (validates hash AND words with Coinkite's own code).**
On the Coldcard: *New Seed Words → Advanced → 24 Word Dice Roll* and press
1–6 for each of your rolls. While you type, the device shows the running
hash — the final one must match step 5's hash — and then it shows the seed
words, which must match your paper copy word-for-word. If they match, you
can keep the wallet on the device directly (that is Coinkite's intended flow)
and you never needed to type the words anywhere.

**D. Coinkite's official verifier on Tails.** Tails ships Python, so on a
Tails stick you can also run `echo <your-rolls> | python3 rolls.py`
(download `rolls.py` from the Coinkite docs page) and compare. That is the
reference implementation this toolkit was tested against.

> Foundation Passport owners:** Passport has no on-device dice derivation
> in its open-source firmware (checked July 2026, both v1 and v2 repos) —
> "dice roll support" there means *importing* words you generated elsewhere.
> A Passport is still a useful second-device check at the **word level**:
> import the 24 words and confirm it loads the same wallet (compare the
> first receive address with the Coldcard's). It cannot check the
> dice→hash step for you; use A or B above for that.

**E. Passphrase-level check: Coldcard ↔ Sparrow on this device.** With the
dice-entered seed active on the Coldcard, open *Passphrase → Edit Phrase*,
enter exactly the passphrase you gave keygen.sh, and choose *Apply* — the
device shows the resulting wallet's fingerprint (**XFP**). In Sparrow **on
the same offline device**, create a wallet from the words with the
passphrase option enabled; the master fingerprint Sparrow shows MUST equal
the Coldcard's XFP. That confirms the passphrase math end-to-end with two
independent implementations (this toolkit's derivation is itself pinned
against the official BIP-39 vectors). The toolkit prints the same XFP
itself, so the keygen output, the Coldcard, and Sparrow must all three
agree — any mismatch means a *different wallet* (wrong passphrase string,
or the temporary-seed trap below), never "close enough".

> **Coldcard temporary-seed trap (firmware ≥ 5.2.0):** if your words are
> loaded as a *temporary* seed — which is the right way to test without
> touching the device's real wallet — the prompt after *Edit Phrase*
> defaults to applying the passphrase to the **master seed** in the secure
> element, *not* to your temporary words. Press **`2`** at that prompt to
> target the temporary seed. Hitting `✔` produces the
> masterSeed+passphrase wallet: a *third*, unrelated fingerprint that
> matches neither the words-only wallet nor words+passphrase. (Coldcard
> documents this at coldcard.com/docs/temporary-seeds/)

If any two methods disagree: stop, do not migrate, and find the typo in your
rolls file first — one wrong digit changes everything.

## Step 7 — migrate your funds off the vulnerable seed

1. Load the **new** dice-derived seed on your signing device (directly via
   the dice flow in 6C, or *Import Existing → 24 Words* using your paper copy).
2. Apply the **same BIP39 passphrase** you gave keygen.sh (Coldcard:
   *Passphrase* menu; Sparrow on the offline device: words + passphrase in
   the import dialog). The wallet only exists as words+passphrase together
   — you need both to restore it.
3. Get a **receive address** for the new wallet and write it down.
4. From the old wallet, send a **small test amount** to that address.
   Confirm it arrives and that you can see it in the new wallet.
5. Sweep the remaining balance in one transaction. Double-check the address
   on the device's screen — malware on an online machine can swap addresses
   in your clipboard/wallet software.
6. When the old wallet is empty, retire the old seed words. Do not reuse the
   old seed or its passphrase for anything.

## Troubleshooting / FAQ

- **`invalid character '7'`** — dice only have faces 1–6. Fix the typo in
  your rolls file; the error names the offending character.
- **"WARNING: Input is only N bits of entropy"** — you entered fewer rolls
  than the target (99 for 24 words, 50 for 12). Roll more and re-run. The
  words are still computed (matching Coinkite's `rolls.py` behaviour), but
  low-entropy seeds are weaker; prefer 100 rolls.
- **Does file formatting matter?** No. All whitespace is stripped; only the
  sequence of digits matters. `record_rolls.sh` writes one digit per line,
  which is easy to proofread against your paper notes.
- **Can I split rolling across sessions?** Yes. Re-run
  `./record_rolls.sh dice_results.txt`; it resumes where you left off.
- **Where are my addresses / xpub?** Deliberately not computed here. This
  toolkit does the minimum math necessary (hash → words) so there is less
  code to audit and trust. Your hardware wallet or wallet software derives
  everything else from the words.
- **Why does keygen.sh require a passphrase?** Because the words alone are
  a single secret, and the point of this migration is defense-in-depth. An
  empty BIP-39 passphrase is cryptographically no passphrase at all, so the
  script insists. (The words are still standard BIP-39 and import anywhere
  — the no-passphrase wallet is simply a *different*, empty one.)
- **A typo in the passphrase?** BIP-39 never reports one: every passphrase
  yields a valid, but different, wallet. The script's double-entry plus the
  XFP cross-check in step 6E are the guardrails. Restoring later and seeing
  an empty wallet? A mistyped passphrase is the first suspect.
- **Forgot the passphrase?** Then the funds are unreachable — by design;
  there is no recovery and nothing to reset. That is why the passphrase
  lives on its own paper, stored separately from the words.
- **Coldcard shows an XFP that matches neither the words-only wallet nor
  words+passphrase?** You applied the passphrase to the master seed instead
  of the temporary seed. With a temporary seed active, the *Apply* prompt
  needs `2` to target the temporary seed (`✔` silently applies it to the
  secure-element master). See the blockquote in step 6E.
- **macOS notes** — the scripts use only tools that ship with macOS
  (`shasum` or `openssl` provide the hashing; perl provides the fast
  passphrase path). Run `precheck.sh` first; it verifies the real
  behaviour rather than assuming.
- **Verify the toolkit itself** — run the test suite: `./tests/run_tests.sh`
  (42 checks: Coinkite's published dice vectors, the official BIP39
  mnemonic and seed-derivation vectors, input handling, passphrase
  handling, fingerprint derivation, sample detection, recorder behaviour,
  end-to-end).

## How the math works (60 seconds)

Each D6 roll carries log2(6) ≈ 2.585 bits of entropy, so 99+ rolls ≈ 256
bits. The rolls, as a plain string like `"352146…"`, are hashed once with
SHA-256 → 32 bytes. That hash is encoded per BIP39: 256 bits + an 8-bit
checksum (the first byte of the SHA-256 of the hash) = 264 bits = 24 groups
of 11 bits; each group indexes a word in the fixed 2048-word list
(`english.txt`, verified by checksum in `precheck.sh`). 12-word mode uses the
first 16 bytes of the same hash and a 4-bit checksum. Identical to Coinkite's
`rolls.py`/`rolls12.py` and to the Coldcard's on-device dice flow, which is
why they cross-validate.

The passphrase stage is BIP-39's second half: `seed =
PBKDF2-HMAC-SHA512(password = words as UTF-8/NFKD, salt = "mnemonic" +
passphrase as UTF-8/NFKD, iterations = 2048)`, 64 bytes. keygen.sh derives
it in a single perl process (core modules only: Digest::SHA,
Unicode::Normalize, Encode) or, without perl, in a slower pure-bash/openssl
fallback restricted to ASCII passphrases. The backend self-tests against an
official BIP-39 vector on every run, and the test suite additionally pins a
value cross-computed with OpenSSL's own PBKDF2. A Coldcard applies the same
passphrase to the same words on-device — which is why its XFP fingerprint
is the end-to-end cross-check anchor. The fingerprint itself is BIP-32:
`master privkey = HMAC-SHA512(key="Bitcoin seed", data=seed)[0:32]`, then
`XFP = HASH160(secp256k1_pubkey(master privkey))[0:4]`. keygen.sh computes
it with openssl (DER-wrapped scalar for the EC step; RIPEMD160 from the
default or legacy provider) and self-tests the whole chain at startup
against the published `73c5da0a` fixture.

## Sources & credits

- Coinkite, *Verifying Dice Roll Math*: https://coldcard.com/docs/verifying-dice-roll-math
  (algorithm, thresholds, and the published `123456` test vector used in our tests)
- Arman the Parman, *DIY Bitcoin Private Key Project*: https://armantheparman.com/dicev2/
- BIP39 wordlist and vectors: https://github.com/bitcoin/bips (bip-0039)
- Coinkite, *BIP-39 Passphrase*: https://coldcard.com/docs/passphrase/
  (on-device passphrase flow; the XFP fingerprint used as cross-check in step 6E)
- Coinkite advisory (2026-07-30): https://blog.coinkite.com/coldcard-mk3-seed-generation-warning/
- Vulnerability analysis: `../RNG_VULN_ANALYSIS.final.md`

Wordlist (`english.txt`) is the official BIP39 list. Everything here is
public domain; audit freely, share freely.
