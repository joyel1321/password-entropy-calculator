"""
Shannon entropy and brute-force crack-time estimation.

Implemented from scratch (no third-party password-strength libraries),
per the assessment spec:

    E = L * log2(R)
    N = 2^E
    seconds = N / attacker_speed

Where a naive computation of N = 2**E would overflow / become
unwieldy for anything but tiny entropies (2^100+ is a 30-digit
number), everything past "total combinations" is done in log-space:

    log10(seconds) = E * log10(2) - log10(attacker_speed)

That log10 value is then bucketed into a human-readable unit
without ever materializing the giant integer.
"""

import math
import string

# Attacker capability assumed by the spec: 10^10 hashes/sec.
ATTACKER_HASHES_PER_SECOND = 10 ** 10

LOG10_2 = math.log10(2)

# ---- Character pool detection -------------------------------------------

DIGITS = set(string.digits)
LOWER = set(string.ascii_lowercase)
UPPER = set(string.ascii_uppercase)
# "Full printable ASCII symbols" bucket per the spec (R = 95) covers every
# printable ASCII character. We detect "symbols" as printable ASCII that
# isn't a letter or digit (space included, since it's printable ASCII).
PRINTABLE = set(string.printable) - set(string.whitespace) | {" "}
SYMBOLS = PRINTABLE - DIGITS - LOWER - UPPER


def detect_char_types(password: str) -> dict:
    """Return which character categories are present in the password."""
    has_lower = any(c in LOWER for c in password)
    has_upper = any(c in UPPER for c in password)
    has_digit = any(c in DIGITS for c in password)
    has_symbol = any(c in SYMBOLS for c in password)
    return {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "numbers": has_digit,
        "symbols": has_symbol,
    }


def pool_size(char_types: dict) -> int:
    """
    Map detected character categories to a pool size R, following the
    spec's fixed buckets:

        digits only          -> 10
        lowercase only       -> 26
        mixed case letters   -> 52
        alphanumeric         -> 62
        anything with symbols-> 95
    """
    has_lower = char_types["lowercase"]
    has_upper = char_types["uppercase"]
    has_digit = char_types["numbers"]
    has_symbol = char_types["symbols"]

    if has_symbol:
        return 95
    if has_lower and has_upper and has_digit:
        return 62
    if has_lower and has_upper:
        return 52
    if has_digit and not has_lower and not has_upper:
        return 10
    if has_lower and not has_upper and not has_digit:
        return 26
    if has_upper and not has_lower and not has_digit:
        return 26  # uppercase-only behaves like the lowercase-only case

    # Mixed digit + single-case letters: not an explicit bucket in the
    # spec's table, so it's treated as the alphanumeric case (R = 62)
    # since both letters and digits are present.
    if has_digit and (has_lower or has_upper):
        return 62

    return 0  # empty password / no recognized characters


# ---- Entropy & crack time -------------------------------------------------

def calculate_entropy(password: str) -> dict:
    """
    Compute entropy (bits), pool size, and character types for a password.
    """
    char_types = detect_char_types(password)
    length = len(password)
    r = pool_size(char_types)

    if length == 0 or r == 0:
        entropy_bits = 0.0
    else:
        entropy_bits = length * math.log2(r)

    return {
        "length": length,
        "pool_size": r,
        "char_types": char_types,
        "entropy_bits": round(entropy_bits, 2),
    }


def _format_duration(seconds_log10: float) -> str:
    """
    Convert a log10(seconds) value into a human-readable duration string,
    without ever constructing the actual (potentially enormous) number.
    """
    if seconds_log10 < 0:
        return "Instantly"

    seconds = 10 ** seconds_log10 if seconds_log10 < 15 else None

    if seconds is not None:
        if seconds < 1:
            return "Instantly"
        if seconds < 60:
            return f"{seconds:.1f} seconds"
        if seconds < 3600:
            return f"{seconds / 60:.1f} minutes"
        if seconds < 86400:
            return f"{seconds / 3600:.1f} hours"
        if seconds < 31557600:
            return f"{seconds / 86400:.1f} days"
        if seconds < 31557600 * 100:
            return f"{seconds / 31557600:.1f} years"
        centuries = seconds / (31557600 * 100)
        return f"{centuries:,.1f} centuries"

    # Entropy is large enough that 10^x would overflow / be meaningless
    # to print as a float. Report centuries using log-space arithmetic.
    centuries_log10 = seconds_log10 - math.log10(31557600 * 100)
    return f"~10^{centuries_log10:.1f} centuries"


def estimate_crack_time(entropy_bits: float,
                         attacker_speed: int = ATTACKER_HASHES_PER_SECOND) -> dict:
    """
    Given entropy in bits, estimate time to brute-force in seconds
    (log-space) and as a human-readable string.
    """
    if entropy_bits <= 0:
        return {"seconds_log10": None, "human_readable": "Instantly"}

    # log10(seconds) = E * log10(2) - log10(attacker_speed)
    seconds_log10 = entropy_bits * LOG10_2 - math.log10(attacker_speed)
    human = _format_duration(seconds_log10)

    return {
        "seconds_log10": round(seconds_log10, 2),
        "human_readable": human,
    }


def strength_label(entropy_bits: float) -> str:
    """Simple bucketed strength rating for the UI's color indicator."""
    if entropy_bits < 28:
        return "weak"
    if entropy_bits < 60:
        return "moderate"
    return "strong"


def evaluate_password(password: str) -> dict:
    """Full evaluation pipeline used by the API endpoint."""
    entropy_result = calculate_entropy(password)
    crack_time = estimate_crack_time(entropy_result["entropy_bits"])

    return {
        "length": entropy_result["length"],
        "entropy_bits": entropy_result["entropy_bits"],
        "pool_size": entropy_result["pool_size"],
        "char_types": entropy_result["char_types"],
        "crack_time": crack_time,
        "strength": strength_label(entropy_result["entropy_bits"]),
    }