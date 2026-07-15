"""Tests demonstrating the security properties described in the report."""

from fastapi.testclient import TestClient

from app.main import app
from app.security import (
    generate_keypair,
    hash_password,
    sign_transaction,
    verify_password,
    verify_transaction,
)

client = TestClient(app)


# ---------- Hashing properties ----------

def test_hash_is_salted_and_not_plaintext():
    h1 = hash_password("CorrectHorse9!")
    h2 = hash_password("CorrectHorse9!")
    assert "CorrectHorse9!" not in h1
    # Unique salt => same password, different hashes (defeats rainbow tables)
    assert h1 != h2
    assert verify_password("CorrectHorse9!", h1)
    assert verify_password("CorrectHorse9!", h2)
    assert not verify_password("wrong-password", h1)


# ---------- Digital signature properties ----------

def test_signature_verifies_and_detects_tampering():
    private_key, public_key = generate_keypair()
    tx = {"from_user": "alex", "to_account": "GM001", "amount": 250.0}
    sig = sign_transaction(tx, private_key)

    # Integrity + authenticity: valid signature verifies
    assert verify_transaction(tx, sig, public_key)

    # Integrity: any change to the data invalidates the signature
    tampered = dict(tx, amount=25000.0)
    assert not verify_transaction(tampered, sig, public_key)

    # Authentication: a different key pair cannot forge the signature
    _, other_public = generate_keypair()
    assert not verify_transaction(tx, sig, other_public)


# ---------- End-to-end API workflow ----------

def test_register_login_transact_verify():
    r = client.post("/register", json={"username": "alex", "password": "S3curePass!"})
    assert r.status_code == 201

    r = client.post("/login", json={"username": "alex", "password": "S3curePass!"})
    assert r.status_code == 200
    token = r.json()["session_token"]

    r = client.post("/transactions", json={
        "session_token": token, "to_account": "GM-4471", "amount": 500.0,
    })
    assert r.status_code == 201
    record = r.json()

    # Untampered record verifies
    r = client.post("/transactions/verify", json=record)
    assert r.json()["valid"] is True

    # Tampered amount is detected
    record["transaction"]["amount"] = 50000.0
    r = client.post("/transactions/verify", json=record)
    assert r.json()["valid"] is False


def test_wrong_password_rejected():
    client.post("/register", json={"username": "mariam", "password": "Str0ngPass!"})
    r = client.post("/login", json={"username": "mariam", "password": "guess1234"})
    assert r.status_code == 401
