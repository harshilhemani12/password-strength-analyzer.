import getpass
import hashlib
import math
import os
import random
import secrets
import sqlite3
import string

DB_FILE = "used_passwords.db"

COMMON = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "password1", "iloveyou", "admin", "welcome", "letmein", "monkey",
    "dragon", "football", "111111", "123123", "qwerty123", "login",
    "passw0rd", "admin123", "india123", "sunshine", "princess",
}

WORDS = ["tiger", "river", "cloud", "maple", "orbit", "pepper", "lemon",
         "rocket", "garden", "violin", "marble", "comet", "harbor", "falcon"]

LEET = {"a": "@", "e": "3", "i": "!", "o": "0", "s": "$", "t": "7"}


# ---------- database (reuse check) ----------

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("CREATE TABLE IF NOT EXISTS history (salt BLOB, hash BLOB)")
    return conn


def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)


def was_used_before(password):
    conn = get_db()
    rows = conn.execute("SELECT salt, hash FROM history").fetchall()
    conn.close()
    for salt, stored in rows:
        if hash_pw(password, salt) == stored:
            return True
    return False


def save_password(password):
    salt = os.urandom(16)
    conn = get_db()
    conn.execute("INSERT INTO history VALUES (?, ?)", (salt, hash_pw(password, salt)))
    conn.commit()
    conn.close()


# ---------- analysis ----------

def pool_size(password):
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += 32
    return size


def has_sequence(password):
    p = password.lower()
    for i in range(len(p) - 2):
        a, b, c = ord(p[i]), ord(p[i + 1]), ord(p[i + 2])
        if b - a == 1 and c - b == 1:
            return True
        if a - b == 1 and b - c == 1:
            return True
    return False


def has_repeats(password):
    for i in range(len(password) - 2):
        if password[i] == password[i + 1] == password[i + 2]:
            return True
    return False


def analyze(password):
    score = 0
    problems = []

    # length
    if len(password) >= 16:
        score += 40
    elif len(password) >= 12:
        score += 30
    elif len(password) >= 8:
        score += 15
    else:
        problems.append("Too short, use at least 12 characters")

    # complexity
    kinds = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation for c in password),
    ])
    score += kinds * 10
    if kinds < 3:
        problems.append("Mix uppercase, lowercase, numbers and symbols")

    # entropy = length * log2(pool)
    entropy = len(password) * math.log2(pool_size(password)) if password else 0
    if entropy >= 60:
        score += 20

    # uniqueness
    if password.lower() in COMMON:
        score = min(score, 10)
        problems.append("This is a very common password")
    if has_sequence(password):
        score -= 10
        problems.append("Avoid sequences like abc or 123")
    if has_repeats(password):
        score -= 10
        problems.append("Avoid repeated characters like aaa")
    if was_used_before(password):
        score = min(score, 10)
        problems.append("You have used this password before")

    score = max(0, min(score, 100))
    if score < 30:
        label = "Weak"
    elif score < 60:
        label = "Medium"
    elif score < 80:
        label = "Strong"
    else:
        label = "Very Strong"
    return score, label, entropy, problems


# ---------- suggestions ----------

def suggest(password):
    suggestions = []

    # 1. tweak what they typed
    base = "".join(LEET.get(c.lower(), c) if random.random() < 0.6 else c
                   for c in password)
    base = base.capitalize()
    extra = "".join(secrets.choice(string.digits + "#$%&*?") for _ in range(4))
    suggestions.append(base + extra)

    # 2. passphrase
    words = random.sample(WORDS, 3)
    suggestions.append("-".join(w.capitalize() for w in words) + str(secrets.randbelow(90) + 10))

    # 3. fully random
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    suggestions.append("".join(secrets.choice(chars) for _ in range(16)))
    return suggestions


# ---------- main ----------

def main():
    print("=== Password Strength Analyzer ===")
    print("(type 'q' to quit)\n")
    while True:
        pw = getpass.getpass("Enter a password: ")
        if pw.lower() == "q":
            break
        if not pw:
            print("Password can't be empty.\n")
            continue

        score, label, entropy, problems = analyze(pw)
        print(f"\nScore   : {score}/100 ({label})")
        print(f"Entropy : {entropy:.1f} bits")
        if problems:
            print("Issues:")
            for p in problems:
                print("  -", p)

        if score < 60:
            print("Try one of these instead:")
            for s in suggest(pw):
                print("  ", s)
        elif not was_used_before(pw):
            ans = input("Save this password's hash to prevent reuse? (y/n): ")
            if ans.lower() == "y":
                save_password(pw)
                print("Saved (stored as a salted hash, not plain text).")
        print()


if __name__ == "__main__":
    main()
