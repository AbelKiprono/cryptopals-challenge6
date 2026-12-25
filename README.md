# Cryptopals Set 1 Challenge 6 — Repeating-Key XOR Cracker

A Python implementation of the classic **Cryptopals Set 1 Challenge 6** attack: recover a repeating-key XOR key and plaintext from base64-encoded ciphertext alone.

## What it does

- **Key-length detection** via normalized Hamming distance between adjacent blocks
- **Single-byte XOR cracking** per transposed column (frequency analysis + printable-byte filtering + word bonus)
- **Full plaintext recovery** with verification by re-encryption

## How the attack works

1. **Decode base64** ciphertext to raw bytes.
2. **Guess key length**: for each candidate length 1–40, split into blocks, compute the average **Hamming distance** (differing bits) between adjacent blocks, and normalize by key length. The correct length has the **smallest** normalized distance.
3. **Transpose blocks** into one byte-string per key position (same structure as Vigenère).
4. **Crack each column** as a single-byte XOR: try all 256 keys, score by English chi-squared + word bonus, reject non-printable candidates.
5. **Rank candidate lengths** by combining plaintext quality with Hamming evidence, so a lucky-looking garbage decryption can't beat the true length.
6. **Normalize** the recovered key (collapse periodic patterns like `ICEICE` → `ICE`).
7. **Verify** by re-encrypting the recovered plaintext with the recovered key — must equal the original ciphertext.

## Usage

```bash
# Generate test data (writes ciphertext.txt)
python make_test_data.py

# Crack it
python cli.py crack ciphertext.txt

# Encrypt with a known repeating key
python cli.py encrypt "some text" --key SECRETKEY



Sample crack output:
Top key-length candidates (len, normalized Hamming distance):
  len  9 | 2.611
  len 18 | 2.641
  len 36 | 2.663
  ...

Recovered key length: 9
Recovered key:        b'SECRETKEY'
Score:                67.68

Plaintext:
Burning 'em, if you ain't quick and nimble
...


Verification
Official Cryptopals test vector: hamming_distance(b"this is a test", b"wokka wokka!!!") == 37

XOR round-trip: xor(xor(data, key), key) == data

Base64 round-trip

Single-byte XOR known-key recovery

Full attack: recovers b'SECRETKEY' and the exact plaintext, with re-encryption check

Run the tests:
python -m unittest discover -s tests -v


Project structure
cryptopals-challenge6/
├── xor.py               # XOR, Hamming distance, base64 helpers
├── challenge6.py        # key-length detection, single-byte XOR, full attack
├── make_test_data.py    # generates a known ciphertext for testing
├── cli.py               # command-line interface
├── ciphertext.txt       # generated test ciphertext (base64)
├── tests/
│   ├── __init__.py
│   └── test_challenge6.py
└── README.md