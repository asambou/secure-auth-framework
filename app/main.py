"""
Demo FastAPI application: secure registration, login, and signed
transactions for an online-banking-style web application.

Run:  uvicorn app.main:app --reload
Docs: http://127.0.0.1:8000/docs

NOTE: users and transactions are kept in memory for demonstration only.
In production, replace with a real database and store the private key in
an HSM/KMS — never in source code.
"""

from __future__ import annotations

import base64
import secrets
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from app.security import (
    generate_keypair,
    hash_password,
    public_key_pem,
    sign_transaction,
    verify_password,
    verify_transaction,
)

app = FastAPI(title="Secure Authentication & Integrity Framework (CS 3340 U4)")

# In-memory stores (demo only)
USERS: dict[str, str] = {}          # username -> salted bcrypt hash
SESSIONS: dict[str, str] = {}       # session token -> username
TRANSACTIONS: list[dict] = []       # signed transaction records

# Server signing key pair (demo only — use an HSM/KMS in production)
PRIVATE_KEY, PUBLIC_KEY = generate_keypair()


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class TransferRequest(BaseModel):
    session_token: str
    to_account: str
    amount: float = Field(gt=0)


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(creds: Credentials):
    """Store ONLY the salted bcrypt hash — never the plaintext password."""
    if creds.username in USERS:
        raise HTTPException(409, "Username already exists")
    USERS[creds.username] = hash_password(creds.password)
    return {"message": "Registered. Password stored as salted bcrypt hash."}


@app.post("/login")
def login(creds: Credentials):
    """Recompute the salted hash of the submitted password and compare."""
    stored_hash = USERS.get(creds.username)
    if not stored_hash or not verify_password(creds.password, stored_hash):
        # Same error for unknown user and wrong password (no user enumeration)
        raise HTTPException(401, "Invalid username or password")
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = creds.username
    return {"session_token": token}


@app.post("/transactions", status_code=status.HTTP_201_CREATED)
def create_transaction(req: TransferRequest):
    """Hash + sign the transaction so any tampering is detectable."""
    username = SESSIONS.get(req.session_token)
    if not username:
        raise HTTPException(401, "Not authenticated")

    transaction = {
        "from_user": username,
        "to_account": req.to_account,
        "amount": req.amount,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    signature = sign_transaction(transaction, PRIVATE_KEY)
    record = {
        "transaction": transaction,
        "signature_b64": base64.b64encode(signature).decode(),
    }
    TRANSACTIONS.append(record)
    return record


@app.post("/transactions/verify")
def verify(record: dict):
    """
    Anyone holding the server's public key can verify a record.
    Returns valid=False if the data was altered or the signature forged.
    """
    try:
        signature = base64.b64decode(record["signature_b64"])
        valid = verify_transaction(record["transaction"], signature, PUBLIC_KEY)
    except (KeyError, ValueError):
        raise HTTPException(400, "Malformed record")
    return {"valid": valid}


@app.get("/public-key")
def get_public_key():
    """Distribute the verification key (via a CA certificate in production)."""
    return {"public_key_pem": public_key_pem(PUBLIC_KEY)}
