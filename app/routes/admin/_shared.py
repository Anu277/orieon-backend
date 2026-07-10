"""Shared helpers/constants for the admin route package."""

import secrets
import string


def generate_code() -> str:
    """Generate ORIEON-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX format code."""
    chars = string.ascii_uppercase + string.digits
    parts = [
        "".join(secrets.choice(chars) for _ in range(5))
        for _ in range(5)
    ]
    return "ORIEON-" + "-".join(parts)
