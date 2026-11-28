"""
tests/conftest.py - Global test configuration for unit and E2E test suites.
"""

import os

# Default test harness signing key for offline license and triage verification unit tests
os.environ.setdefault(
    "VIBESEC_PRIVATE_SIGNING_KEY",
    "c526817c4912e26fe15e9a897bc0a732b5718212278156fd1de849243b4b0a6f",
)
