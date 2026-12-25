import string
from collections import Counter
from xor import xor_bytes, hamming_distance, decode_base64

ENGLISH_FREQ = {
    'A': 0.0817, 'B': 0.0150, 'C': 0.0278, 'D': 0.0425,
    'E': 0.1270, 'F': 0.0223, 'G': 0.0202, 'H': 0.0609,
    'I': 0.0697, 'J': 0.0015, 'K': 0.0077, 'L': 0.0403,
    'M': 0.0241, 'N': 0.0675, 'O': 0.0751, 'P': 0.0193,
    'Q': 0.0010, 'R': 0.0599, 'S': 0.0633, 'T': 0.0906,
    'U': 0.0276, 'V': 0.0098, 'W': 0.0236, 'X': 0.0015,
    'Y': 0.0197, 'Z': 0.0007,
}

COMMON_WORDS = {
    "THE", "AND", "FOR", "ARE", "BUT", "NOT", "YOU", "ALL",
    "CAN", "HAD", "HER", "WAS", "ONE", "OUR", "OUT", "DAY",
    "HAS", "HIM", "HIS", "HOW", "MAN", "NEW", "NOW", "OLD",
    "SEE", "TWO", "WAY", "WHO", "BOY", "DID", "ITS", "LET",
    "PUT", "SAY", "SHE", "TOO", "USE", "THIS", "THAT", "WITH",
    "FROM", "HAVE", "THEY", "WILL", "WOULD", "THERE", "THEIR",
    "WHAT", "ABOUT", "WHICH", "WHEN", "MAKE", "LIKE", "TIME",
    "JUST", "KNOW", "TAKE", "PEOPLE", "INTO", "YEAR", "YOUR",
    "GOOD", "SOME", "COULD", "THEM", "OTHER", "THAN", "THEN",
    "LOOK", "ONLY", "COME", "OVER", "THINK",
}

def chi_squared_score(data):
    """Lower is more English-like. data is bytes."""
    try:
        text = data.decode("ascii").upper()
    except UnicodeDecodeError:
        return float("inf")
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return float("inf")
    n = len(letters)
    counts = Counter(letters)
    score = 0.0
    for letter, expected in ENGLISH_FREQ.items():
        observed = counts.get(letter, 0) / n
        score += (observed - expected) ** 2 / expected
    return score

def printable_penalty(data):
    """Penalize non-printable bytes heavily."""
    penalty = 0.0
    for b in data:
        if b in (9, 10, 13):
            continue
        if 32 <= b < 127:
            continue
        penalty += 5.0
    return penalty

def word_bonus(data):
    try:
        text = data.decode("ascii").upper()
    except UnicodeDecodeError:
        return 0.0
    words = text.split()
    return 2.0 * sum(1 for w in words if w in COMMON_WORDS)
def collapse_key(key):
    n = len(key)
    for d in range(1, n + 1):
        if n % d == 0 and key[:d] * (n // d) == key:
            return key[:d]
    return key

def crack_single_byte_xor(data):
    """Return (key_byte, plaintext_bytes, score) best over 256 keys. Higher score = better."""
    best = None
    for key in range(256):
        plain = bytes(b ^ key for b in data)
        if printable_penalty(plain) > 0:
            continue
        sc = -chi_squared_score(plain) + word_bonus(plain)
        if best is None or sc > best[2]:
            best = (key, plain, sc)
    if best is None:
        # fallback: no printable candidate
        key = 0
        plain = data
        best = (key, plain, -1e9)
    return best

def guess_key_lengths(data, max_len=40, top_n=5):
    """Return list of (key_len, normalized_hamming) sorted best first."""
    scores = []
    for k in range(1, max_len + 1):
        blocks = [data[i:i + k] for i in range(0, len(data), k)]
        blocks = [b for b in blocks if len(b) == k]
        if len(blocks) < 2:
            continue
        dists = []
        for i in range(0, len(blocks) - 1, 2):
            dists.append(hamming_distance(blocks[i], blocks[i + 1]) / k)
        if dists:
            scores.append((k, sum(dists) / len(dists)))
    scores.sort(key=lambda x: x[1])
    return scores[:top_n]

def break_repeating_key_xor(data, max_len=40):
    guesses = guess_key_lengths(data, max_len, top_n=5)
    best = None
    for key_len, hamming in guesses:
        # Skip lengths where each column has too few bytes to crack reliably
        if key_len > len(data) // 4:
            continue

        columns = [bytes(data[i::key_len]) for i in range(key_len)]
        key = bytes(crack_single_byte_xor(col)[0] for col in columns)
        plaintext = xor_bytes(data, key)
        sc = -chi_squared_score(plaintext) + word_bonus(plaintext) - printable_penalty(plaintext)

        # Combine plaintext quality with key-length evidence (lower hamming = better)
        # Hamming is per-byte; multiply by 10 to make it comparable to chi² scale
        combined = sc - 10.0 * hamming

        if best is None or combined > best[4]:
            best = (key, plaintext, sc, key_len, combined)
    key, plaintext, sc, key_len, _ = best
    key = collapse_key(key)
    return key, plaintext, sc, len(key), guesses