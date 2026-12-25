import argparse
import sys
from xor import encode_base64, decode_base64, xor_bytes
from challenge6 import break_repeating_key_xor

def main():
    parser = argparse.ArgumentParser(description="Cryptopals Set 1 Challenge 6: break repeating-key XOR")
    sub = parser.add_subparsers(dest="command", required=True)

    crk = sub.add_parser("crack", help="Crack base64-encoded repeating-key XOR ciphertext")
    crk.add_argument("file", help="Path to file containing base64 ciphertext")
    crk.add_argument("--max-len", type=int, default=40)

    enc = sub.add_parser("encrypt", help="Encrypt text with repeating-key XOR")
    enc.add_argument("text")
    enc.add_argument("--key", required=True)

    args = parser.parse_args()

    if args.command == "crack":
        with open(args.file, "r") as f:
            b64 = f.read()
        data = decode_base64(b64)
        key, plaintext, score, key_len, guesses = break_repeating_key_xor(data, args.max_len)
        print("Top key-length candidates (len, normalized Hamming distance):")
        for k, d in guesses:
            print(f"  len {k:2d} | {d:.3f}")
        print(f"\nRecovered key length: {key_len}")
        print(f"Recovered key:        {key!r}")
        print(f"Score:                {score:.2f}")
        print(f"\nPlaintext:\n{plaintext.decode('ascii', errors='replace')}")
    elif args.command == "encrypt":
        key = args.key.encode("ascii")
        data = args.text.encode("ascii")
        print(encode_base64(xor_bytes(data, key)))

if __name__ == "__main__":
    main()