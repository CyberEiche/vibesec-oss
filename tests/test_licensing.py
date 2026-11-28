from datetime import datetime, timedelta, timezone
from vibesec.licensing.signer import sign_license
from vibesec.licensing.verifier import verify_license_token


def test_sign_and_verify_valid_license():
    future_date = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
    token = sign_license(
        customer="Acme Corp",
        expires_at=future_date,
        allowed_orgs=["acme", "acme-infra"],
        features=["sast", "ai-remediation"],
        max_seats=25,
    )

    valid, claims, msg = verify_license_token(token)
    assert valid is True
    assert claims is not None
    assert claims.customer == "Acme Corp"
    assert claims.max_seats == 25
    assert claims.allows_feature("ai-remediation") is True
    assert claims.allows_feature("enterprise-reporting") is False
    assert claims.allows_org("acme") is True
    assert claims.allows_org("other-corp") is False


def test_verify_tampered_license_fails():
    future_date = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
    token = sign_license(customer="Acme Corp", expires_at=future_date)

    parts = token.split(".")
    # Tamper with the payload part
    tampered_token = f"{parts[0][:-2]}AA.{parts[1]}"

    valid, claims, msg = verify_license_token(tampered_token)
    assert valid is False
    assert "Invalid digital signature" in msg or "tampered" in msg


def test_verify_expired_license_fails():
    past_date = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    token = sign_license(customer="Old Corp", expires_at=past_date)

    valid, claims, msg = verify_license_token(token)
    assert valid is False
    assert claims is not None
    assert "expired" in msg.lower()

