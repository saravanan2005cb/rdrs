import math
from pathlib import Path


def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    length = len(data)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    for count in counts:
        if count > 0:
            probability = count / length
            entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def calculate_file_entropy(file_path: str | Path, max_bytes: int = 65536) -> float:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return 0.0

    if max_bytes <= 0:
        raise ValueError("max_bytes must be greater than 0")

    with path.open("rb") as f:
        chunk = f.read(max_bytes)

    return calculate_shannon_entropy(chunk)
