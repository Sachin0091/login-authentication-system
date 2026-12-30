"""Login Authentication System

A CLI user authentication system demonstrating secure password storage
(PBKDF2-HMAC-SHA256, random per-user salt), and brute-force mitigation via
account lockout after repeated failed attempts.

Users are stored in a local JSON file. This is an educational demo, not a
production auth system (a real system would use a proper database and
would not store user data in a plaintext-readable JSON file).
"""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import sys
import time

DB_FILE = "users.json"
PBKDF2_ITERATIONS = 480_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 30
MIN_PASSWORD_LENGTH = 12
# One message for every failure: a different text for a wrong password or a
# locked account would confirm that the username exists.
LOGIN_FAILED = (
    "Login failed: invalid username or password. "
    f"After {MAX_FAILED_ATTEMPTS} failures an account is locked for {LOCKOUT_SECONDS}s."
)


def load_db() -> dict:
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE, "r") as f:
        return json.load(f)


def save_db(db: dict) -> None:
    # Write a private temporary file, then swap it in, so other users cannot
    # read the hashes and an interrupted write cannot destroy the database.
    tmp = DB_FILE + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(db, f, indent=2)
    os.replace(tmp, DB_FILE)


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, PBKDF2_ITERATIONS
    ).hex()


def register(username: str, password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"Error: password must be at least {MIN_PASSWORD_LENGTH} characters.", file=sys.stderr)
        sys.exit(1)

    db = load_db()
    if username in db:
        print(f"Error: user '{username}' already exists.", file=sys.stderr)
        sys.exit(1)

    salt = os.urandom(16)
    db[username] = {
        "salt": salt.hex(),
        "hash": hash_password(password, salt),
        "failed_attempts": 0,
        "locked_until": 0,
    }
    save_db(db)
    print(f"User '{username}' registered.")


def login(username: str, password: str) -> None:
    db = load_db()
    user = db.get(username)

    # Always run a hash operation, even for unknown users, to avoid leaking
    # via timing whether a username exists.
    dummy_salt = os.urandom(16)
    if user is None:
        hash_password(password, dummy_salt)
        print(LOGIN_FAILED)
        sys.exit(1)

    now = time.time()
    salt = bytes.fromhex(user["salt"])
    candidate_hash = hash_password(password, salt)

    if user["locked_until"] > now:
        print(LOGIN_FAILED)
        sys.exit(1)

    if hmac.compare_digest(candidate_hash, user["hash"]):
        user["failed_attempts"] = 0
        user["locked_until"] = 0
        save_db(db)
        print(f"Welcome, {username}! Login successful.")
    else:
        user["failed_attempts"] += 1
        if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            user["locked_until"] = now + LOCKOUT_SECONDS
            user["failed_attempts"] = 0
        save_db(db)
        print(LOGIN_FAILED)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Simple secure login authentication system.")
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="Register a new user")
    reg.add_argument("username")

    log = sub.add_parser("login", help="Log in as an existing user")
    log.add_argument("username")

    args = parser.parse_args()
    password = getpass.getpass("Password: ")

    if args.command == "register":
        register(args.username, password)
    elif args.command == "login":
        login(args.username, password)


if __name__ == "__main__":
    main()
