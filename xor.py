import base64

def xor_bytes(a, b):
    """XOR two byte strings; repeats b if shorter."""
    return bytes(x ^ b[i % len(b)] for i, x in enumerate(a))

def hamming_distance(a, b):
    """Number of differing bits between equal-length byte strings."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def decode_base64(s):
    # Accept bytes or str; strip BOM, whitespace, newlines
    if isinstance(s, bytes):
        s = s.decode("ascii", errors="ignore")
    s = s.lstrip("\ufeff").strip()
    s = "".join(s.split())  # remove all whitespace
    return base64.b64decode(s)

def encode_base64(b):
    return base64.b64encode(b).decode("ascii")