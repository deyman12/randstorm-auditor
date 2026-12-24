# Randstorm Auditor

Audit your own keys, entropy, and seeds for the weak random number
generators behind the 2011 to 2015 browser wallet weakness and
related disclosures. Pure Python, standard library only, offline.

## Scope

This is a defensive auditor for your own material only. It never
checks balances, never touches a network, and never processes
anyone else's keys. A "not found" verdict rules out only the window
or space actually searched. A "vulnerable" verdict means the key
was reproduced exactly from a weak generator: treat it as
compromised, move any funds to a fresh key generated with a
cryptographic RNG, then stop using the old key.

## Install

```bash
pip install git+https://github.com/deyman12/randstorm-auditor.git
```

## Usage

Show the background, the keyspace sizes, and the limits:

```bash
randstorm-audit info
```

Check a private key against MWC1616 timestamp seeds around its
creation time (epoch seconds or YYYY-MM-DD), plus a raw 32-bit
seed window:

```bash
randstorm-audit audit-key --priv <hex> --created 1325376000 --window-seconds 3600
randstorm-audit audit-key --address <p2pkh-address> --created 2012-01-01 --window-seconds 86400
randstorm-audit audit-key --priv <hex> --raw-base 0x20000000 --raw-size 65536
```

The audit-key command exits 0 when nothing was found and 2 when
the key was reproduced from a weak generator. You can pass an
address instead of a private key when you do not want to handle
key material at all.

Check entropy bytes against the CryptoJS WordArray.random()
generator (CVE-2026-71851):

```bash
randstorm-audit audit-entropy --entropy <hex> --seed-bits 24
```

Check a 32-byte seed against the Yasmarang timer-window model.
The device identifier is read from your own device:

```bash
randstorm-audit audit-yasmarang --seed <hex> --device-id 0x1A2B3C4D --timer-window 1048576
randstorm-audit audit-yasmarang --seed <sha256d-hex> --device-id 0x1A2B3C4D --hash-variant sha256d
```

Show exhaustion times for the MWC1616 keyspaces:

```bash
randstorm-audit keyspace --rate 141.56
```

Build a synthetic test wallet to try the audit commands on. The
key is synthetic test material with no funds and no value. Never
use it for real funds:

```bash
randstorm-audit gen-test-wallet --timestamp 1325376500
randstorm-audit gen-test-wallet --raw-seed 0x20000064
```

## What it checks

- MWC1616 timestamp-seeded keys. The 2011 to 2015 browser wallet
  weakness, disclosed 14 November 2023: the era JavaScript wallet
  library filled its entropy pool from the era browsers'
  Math.random(), which in the era V8 Chrome engine was MWC1616, a
  multiply-with-carry generator with about 32 bits of effective
  state. A key seeded from its creation timestamp, or from a raw
  32-bit seed, is reproducible from a small space.
- CryptoJS 3.x WordArray.random() entropy (CVE-2026-71851). The
  vulnerable generator is a custom variation of Marsaglia's
  multiply-with-carry generator, seeded from Math.random(),
  present in crypto-js 3.1.2-4 through 3.x except 3.2.0 and 3.2.1,
  replaced by the platform cryptographic API in 4.0.0. A nominal
  128-bit request collapses to about 2^39 effective bits, and a
  nominal 256-bit request to about 2^47. The count is 32 + 2n - 1
  bits for n words, checked live by the sign-accounting test.
- Yasmarang timer-window seeds. Firmware released 29 March 2021
  through 30 July 2026 used the Yasmarang software PRNG instead of
  the hardware RNG for seed generation. The fallback stream is
  seeded from a device identifier XOR a timer value, with fixed
  RTC registers, so the seed space collapses to the timer window:
  about 40 bits on Mk2/Mk3, about 72 bits on Mk4/Mk5/Q (the latter
  adds a boot reseed from secure-element material). The hotfix tag
  of 31 July 2026 restored the hardware RNG.

## Keyspace sizes

- Pure 32-bit seed space: 2^32 candidates (about 4.29 billion).
- Timestamp-millisecond space 2011 to 2015: 157,766,399 seconds,
  about 1.58 x 10^11 candidates at one candidate per millisecond.
- At 10^6 candidates per second, the pure space takes about
  1.19 hours and the timestamp-millisecond space about 1.83 days.
  At 10^8 per second, they take about 42.9 seconds and about
  26.29 minutes. The pure-Python implementation here runs at about
  140 candidates per second for full key derivation, so it audits
  windows, not full spaces.

## Limits

- The timestamp audit searches one candidate per second around
  the creation time you give. The real pipeline is MWC1616 state,
  then pool filling, then RC4 stirring, then key derivation, so a
  scanner using only timestamps without a GUID or IV anchor
  produces false negatives. Only a small share of potentially
  affected wallets were practically attackable.
- The Ill Bloom audit enumerates a reduced seed space (default
  24 bits). The real spaces are 2^39 and 2^47, far beyond a
  pure-Python enumeration, so a "not found" verdict rules out
  only the searched reduced space.
- The Yasmarang audit enumerates the timer window you give
  (default 2^20 values). The real Mk2/Mk3 timer space is about
  2^40. The RTC registers are modeled as fixed constants, which
  matches the affected cold-boot behavior.
- Address derivation is pure Python and slow by design (about
  140 keys per second). Keep audit windows small, or run a
  longer window in the background.
- RIPEMD-160 uses hashlib when the OpenSSL build provides it and
  falls back to a self-contained pure-Python implementation
  otherwise, checked against the official test vectors.

## Provenance

Packaged standalone from the lab's Round 194 weak-entropy work:
the MWC1616 pure model (100 of 100 synthetic addresses recovered
in a 2^16 window, first match after 649 candidates), the
CryptoJS WordArray.random() entropy measurement (24-bit staged
target recovered after 11,044,944 candidates in 10.90 seconds,
full pipeline 31.32 candidates per second), the pipeline-mismatch
measurement (timestamp-only scanning misses raw-seeded keys and
mis-centered windows), and the Yasmarang timer-window model
(synthetic seed found at timer 700000 after 700,001 candidates).
No lab dependency: this package is self-contained.
