# Password Strength Analyzer

A command-line tool that checks how strong a password is.

## Features
- Checks length, character variety and estimated entropy
- Flags common passwords, sequences (abc, 123) and repeated characters
- Suggests stronger alternatives
- Optional reuse check: previously accepted passwords are stored in SQLite as salted PBKDF2-SHA256 hashes (never plain text)

## Run
    python analyzer.py

No external libraries needed (Python 3.8+).

## How scoring works
Score out of 100 from length (up to 40), character types (10 each), entropy (20), minus penalties for patterns. Entropy = length x log2(character pool size).

## What I learned
Passwords should never be stored as plain text, salting stops identical passwords from having identical hashes, and length matters more than clever substitutions.
