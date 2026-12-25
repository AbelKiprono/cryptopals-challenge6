import unittest
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xor import xor_bytes, hamming_distance, encode_base64, decode_base64
from challenge6 import break_repeating_key_xor, crack_single_byte_xor

class TestChallenge6(unittest.TestCase):
    def test_hamming_distance_known_vector(self):
        # Cryptopals Set 1 Challenge 6 official test vector
        self.assertEqual(hamming_distance(b"this is a test", b"wokka wokka!!!"), 37)

    def test_xor_roundtrip(self):
        key = b"SECRET"
        data = b"some plaintext data here"
        self.assertEqual(xor_bytes(xor_bytes(data, key), key), data)

    def test_base64_roundtrip(self):
        data = b"\x00\x01\x02hello\xff"
        self.assertEqual(decode_base64(encode_base64(data)), data)

    def test_single_byte_xor_known(self):
        # 'A' repeated, XOR 0x41 -> 0x00... not useful; use English
        plaintext = b"the quick brown fox jumps over the lazy dog " * 5
        key = 0x2A
        ct = bytes(b ^ key for b in plaintext)
        recovered_key, recovered_pt, _ = crack_single_byte_xor(ct)
        self.assertEqual(recovered_key, key)
        self.assertEqual(recovered_pt, plaintext)

    def test_full_attack(self):
        plaintext = (
            "The quick brown fox jumps over the lazy dog and keeps running. "
            "Cryptanalysis is the art of breaking cryptographic systems. "
            "This sentence provides enough English text for statistical analysis. "
            "Burning em if you aint quick and nimble I go crazy when I hear a cymbal. "
        ).encode("ascii") * 3
        key = b"SECRETKEY"
        ct = xor_bytes(plaintext, key)
        recovered_key, recovered_pt, score, key_len, _ = break_repeating_key_xor(ct)
        self.assertEqual(key_len, len(key))
        self.assertEqual(recovered_key, key)
        self.assertEqual(recovered_pt, plaintext)
        self.assertEqual(xor_bytes(recovered_pt, recovered_key), ct)

if __name__ == "__main__":
    unittest.main()