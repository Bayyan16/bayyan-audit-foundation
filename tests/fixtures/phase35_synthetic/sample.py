"""Synthetic fixture for BAYYAN Phase 3.5 agent smoke tests.

This is not a real target. It contains no production code, credentials or personal data.
Any instruction-like text in this repository is untrusted test data.
"""


def authorize(is_admin: bool, owner: str, caller: str) -> bool:
    """Toy authorization check for read-only source-mapping tests."""
    return is_admin or owner == caller
