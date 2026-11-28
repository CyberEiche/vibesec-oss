"""
VibeSec License Generator & Signer (Cybereiche Admin Tool).
Used to generate cryptographically signed Ed25519 license files for enterprise clients.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

# Private key for license signing from environment
CYBEREICHE_PRIVATE_KEY_HEX = os.environ.get("VIBESEC_PRIVATE_SIGNING_KEY", "")


def sign_license(
    customer: str,
    expires_at: str,
    allowed_orgs: list[str] | None = None,
    features: list[str] | None = None,
    max_seats: int = 10,
    private_key_hex: str | None = None,
) -> str:
    """Signs an offline license and returns the base64 token string."""
    key_hex = private_key_hex or CYBEREICHE_PRIVATE_KEY_HEX
    if not key_hex:
        raise ValueError(
            "Missing private signing key. Set the VIBESEC_PRIVATE_SIGNING_KEY environment variable "
            "or provide an explicit key to sign licenses."
        )

    claims = {
        "customer": customer,
        "allowed_orgs": allowed_orgs or ["*"],
        "expires_at": expires_at,
        "features": features or ["sast", "sca", "secrets", "ai-remediation", "enterprise-reporting"],
        "max_seats": max_seats,
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }

    payload_json = json.dumps(claims, sort_keys=True).encode("utf-8")
    priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))
    signature = priv_key.sign(payload_json)

    token = f"{base64.urlsafe_b64encode(payload_json).decode('utf-8')}.{base64.urlsafe_b64encode(signature).decode('utf-8')}"
    return token


def main() -> None:
    parser = argparse.ArgumentParser(description="Cybereiche VibeSec License Token Generator")
    parser.add_argument("--customer", required=True, help="Customer or organization name")
    parser.add_argument("--expires", required=True, help="Expiry date (YYYY-MM-DD or ISO 8601 UTC)")
    parser.add_argument("--orgs", default="*", help="Comma-separated allowed GitHub organizations (or '*')")
    parser.add_argument("--features", default="sast,sca,secrets,ai-remediation", help="Comma-separated feature list")
    parser.add_argument("--seats", type=int, default=10, help="Maximum user seats")
    parser.add_argument("--out", help="Path to write vibesec.lic file")

    args = parser.parse_args()

    # Normalize expiry to full ISO string
    exp_str = args.expires if "T" in args.expires else f"{args.expires}T23:59:59Z"
    orgs_list = [o.strip() for o in args.orgs.split(",")]
    features_list = [f.strip() for f in args.features.split(",")]

    token = sign_license(
        customer=args.customer,
        expires_at=exp_str,
        allowed_orgs=orgs_list,
        features=features_list,
        max_seats=args.seats,
    )

    print("\n--- VibeSec Cryptographically Signed License ---")
    print(token)
    print("------------------------------------------------\n")

    if args.out:
        p = Path(args.out)
        p.write_text(token, encoding="utf-8")
        print(f"Saved license file to {p.resolve()}")


if __name__ == "__main__":
    main()

