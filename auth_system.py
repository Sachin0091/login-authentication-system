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
import json
import os
import sys
import time

DB_FILE = "users.json"
PBKDF2_ITERATIONS = 480_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 30


def load_db() -> dict:
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE, "r") as f:
        return json.load(f)


def save_db(db: dict) -> None:
    with open(DB_FILE, "w") as f:
        json.dump(db, f, indent=2)


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, PBKDF2_ITERATIONS
    ).hex()


def register(username: str, password: str) -> None:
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
        print("Login failed: invalid username or password.")
        sys.exit(1)

    now = time.time()
    if user["locked_until"] > now:
        wait = int(user["locked_until"] - now)
        print(f"Account locked. Try again in {wait}s.")
        sys.exit(1)

    salt = bytes.fromhex(user["salt"])
    candidate_hash = hash_password(password, salt)

    if candidate_hash == user["hash"]:
        user["failed_attempts"] = 0
        user["locked_until"] = 0
        save_db(db)
        print(f"Welcome, {username}! Login successful.")
    else:
        user["failed_attempts"] += 1
        if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            user["locked_until"] = now + LOCKOUT_SECONDS
            user["failed_attempts"] = 0
            print(f"Too many failed attempts. Account locked for {LOCKOUT_SECONDS}s.")
        else:
            remaining = MAX_FAILED_ATTEMPTS - user["failed_attempts"]
            print(f"Login failed: invalid username or password. {remaining} attempt(s) left.")
        save_db(db)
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
