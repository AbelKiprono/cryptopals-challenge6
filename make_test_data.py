from xor import xor_bytes, encode_base64

PLAINTEXT = (
    "Burning 'em, if you ain't quick and nimble\n"
    "I go crazy when I hear a cymbal\n"
    "Burning 'em, if you ain't quick and nimble\n"
    "I go crazy when I hear a cymbal\n"
    "The quick brown fox jumps over the lazy dog and keeps running\n"
    "Cryptanalysis is the art of breaking cryptographic systems.\n"
    "Cryptanalysis is the study of analyzing information systems in order to\n"
    "study the hidden aspects of the systems.\n"
    "Cryptanalysis is used to breach cryptographic security systems and gain\n"
    "access to the contents of encrypted messages, even if the cryptographic\n"
    "key is unknown.\n"
) * 2
KEY = b"SECRETKEY"

data = PLAINTEXT.encode("ascii")
ciphertext = xor_bytes(data, KEY)
b64 = encode_base64(ciphertext)

with open("ciphertext.txt", "w", encoding="ascii", newline="\n") as f:
    f.write(b64 + "\n")

print("wrote ciphertext.txt,", len(b64), "base64 chars")