# Secure Authentication and Integrity Framework

Companion code for the **CS 3340 (Computer Security) Unit 4 group report —
"Building a Secure Authentication and Integrity Framework"** (University of
the People). It implements, in working Python, the two mechanisms the report
describes for an online-banking-style web application:

1. **Password hashing (login)** — salted, adaptive **bcrypt** hashing via
   `passlib`. Plaintext passwords are never stored or compared
   (OWASP Password Storage Cheat Sheet; NIST SP 800-63B).
2. **Digital signatures (transactions)** — each transaction is hashed with
   **SHA-256** and signed with an **RSA-2048** private key (RSA-PSS).
   Verification with the public key proves **integrity**, **authenticity**,
   and **non-repudiation**: altering a single field invalidates the signature.

## Quick start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
# interactive docs: http://127.0.0.1:8000/docs
```

## Run the tests

```bash
pytest -v
```

The tests demonstrate the report's claims: identical passwords produce
different stored hashes (unique salts), wrong passwords are rejected,
tampered transactions fail verification, and signatures cannot be forged
with a different key pair.

## Endpoints

| Method | Path                  | Purpose                                        |
|--------|-----------------------|------------------------------------------------|
| POST   | `/register`           | Store salted bcrypt hash of the password        |
| POST   | `/login`              | Verify password against stored hash, issue token|
| POST   | `/transactions`       | Create a transaction and sign it (SHA-256 + RSA)|
| POST   | `/transactions/verify`| Verify a record's signature (tamper detection)  |
| GET    | `/public-key`         | Distribute the verification (public) key        |

## Disclaimer

Educational demo. In production: use a real database, keep the private key
in an HSM/KMS, distribute the public key via a CA-issued certificate (PKI),
and add rate limiting and MFA.

## Author

Alex Sambou — [github.com/asambou](https://github.com/asambou)
