import hashlib
import re


def compute_sha256(data: bytes) -> str:
    """Compute the SHA-256 cryptographic digest of raw byte content."""
    return hashlib.sha256(data).hexdigest()


def normalize_text_for_simhash(text: str) -> list[str]:
    """Tokenize and normalize text into words for perceptual fingerprinting."""
    cleaned = re.sub(r"[^\w\s]", " ", text.lower())
    words = [w for w in cleaned.split() if len(w) > 1]
    return words


def compute_simhash(text: str) -> str:
    """
    Compute a 64-bit SimHash perceptual fingerprint for text duplicate detection.
    Returns a 16-character hexadecimal string.
    """
    tokens = normalize_text_for_simhash(text)
    if not tokens:
        return "0" * 16

    v = [0] * 64
    for token in tokens:
        # Generate 64-bit token hash using SHA-256
        token_hash = int.from_bytes(hashlib.sha256(token.encode("utf-8")).digest()[:8], byteorder="big")
        for i in range(64):
            bit = (token_hash >> (63 - i)) & 1
            if bit == 1:
                v[i] += 1
            else:
                v[i] -= 1

    fingerprint = 0
    for i in range(64):
        if v[i] > 0:
            fingerprint |= (1 << (63 - i))

    return f"{fingerprint:016x}"


def simhash_hamming_distance(hash1: str, hash2: str) -> int:
    """Compute bitwise Hamming distance between two 16-hex SimHash fingerprints."""
    try:
        val1 = int(hash1, 16)
        val2 = int(hash2, 16)
    except (ValueError, TypeError):
        return 64
    xor_diff = val1 ^ val2
    return xor_diff.bit_count()


def simhash_similarity(hash1: str, hash2: str) -> float:
    """
    Compute percentage similarity (0.0 to 1.0) based on 64-bit Hamming distance.
    Hamming distance of 0 => 1.0 (identical)
    Hamming distance of 64 => 0.0 (completely dissimilar)
    """
    dist = simhash_hamming_distance(hash1, hash2)
    return round(max(0.0, 1.0 - (dist / 64.0)), 4)


def get_simhash_bands(simhash: str) -> tuple[str, str, str, str]:
    """
    Partition 16-hex character (64-bit) SimHash into 4 indexed 16-bit band prefixes.
    Pigeonhole principle guarantees that if Hamming distance <= 3, at least one 16-bit
    band MUST be an exact match, enabling O(1) indexed lookup without table scans.
    """
    sh = (simhash or "").zfill(16)[:16]
    return sh[0:4], sh[4:8], sh[8:12], sh[12:16]
