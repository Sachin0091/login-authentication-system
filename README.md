# Login Authentication System

A CLI demo of a secure username/password authentication flow: registration,
login, salted+hashed password storage, and account lockout after repeated
failed attempts (basic brute-force mitigation).

## Features
- Passwords hashed with PBKDF2-HMAC-SHA256 (480,000 iterations) + random per-user salt
- Never stores or logs plaintext passwords
- Passwords need at least 12 characters
- `users.json` is readable only by your own user account
- Account lockout for 30s after 5 consecutive failed attempts
- Generic error messages (doesn't reveal whether a username exists)
- Local JSON "database" (`users.json`) for simplicity — **educational demo only**,
  not a production-ready auth system

## Usage
```bash
python auth_system.py register alice
# Password: ********

python auth_system.py login alice
# Password: ********
# Welcome, alice! Login successful.
```

## Security notes
This project demonstrates core concepts (salting, key stretching, lockout)
but intentionally keeps scope small. A production system would additionally
need: a real database, HTTPS transport, session/token management, rate
limiting per IP, and audit logging.

## Requirements
Python 3.10+, standard library only.
