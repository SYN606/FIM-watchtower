import hashlib
import hmac
from pathlib import Path


def get_hasher(algorithm: str) -> hashlib._Hash:
    """
    Returns a hashlib-compatible hash object.
    Uses string forward reference to avoid Pylance issues.
    """
    try:
        return hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}") from exc


def calculate_file_hash(
    file_path: str | Path,
    algorithm: str = "sha256",
    chunk_size: int = 65536,
) -> str | None:
    """
    Calculates hash of a file using chunked reading.
    Returns hex digest or None if file cannot be read.
    """

    path = Path(file_path)

    if not path.is_file():
        return None

    try:
        hasher = get_hasher(algorithm)

        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                hasher.update(chunk)

        return hasher.hexdigest()

    except (PermissionError, OSError):
        return None


def verify_file_integrity(
    file_path: str | Path,
    expected_hash: str,
    algorithm: str = "sha256",
    chunk_size: int = 65536,
) -> bool:
    """
    Verifies file integrity using constant-time comparison.
    """

    current_hash = calculate_file_hash(
        file_path=file_path,
        algorithm=algorithm,
        chunk_size=chunk_size,
    )

    if current_hash is None:
        return False

    # Constant-time comparison (prevents timing attacks)
    return hmac.compare_digest(current_hash, expected_hash)


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    """
    Hash in-memory bytes.
    Useful for signing baselines or hashing config blobs.
    """
    hasher = get_hasher(algorithm)
    hasher.update(data)
    return hasher.hexdigest()


def supported_algorithms() -> list[str]:
    """
    Returns available hashing algorithms on current system.
    """
    return sorted(hashlib.algorithms_available)

