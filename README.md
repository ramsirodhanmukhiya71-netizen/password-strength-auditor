# Password Strength Auditor

[![tests](https://github.com/ramsirodhanmukhiya71-netizen/password-strength-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/ramsirodhanmukhiya71-netizen/password-strength-auditor/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)

An offline password strength auditor and generator written in Python (standard library only).

- **Audit** a password: score 0-100, letter grade, heuristic entropy estimate, offline crack-time
  estimate and concrete feedback.
- **Bulk audit** a wordlist file (for lab / research): prints a table and a summary - the
  passwords themselves are never echoed, logged or stored.
- **Generate** cryptographically secure random passwords or word-based passphrases with `secrets`.

Everything runs locally. Nothing is sent over the network, and the audited password is never
written to disk (the JSON report contains only metrics and feedback).

## What it detects

| Weakness | Example | Effect |
| --- | --- | --- |
| Common password / leet variant | `password`, `P@ssw0rd` | score capped near zero |
| Dictionary words (with leet normalisation) | `k9#Qv2!mpassword` | -25 points per word (max -50) |
| Character sequences & keyboard rows | `abcdefgh`, `1234`, `qwerty` | -15 per run (max -30) |
| Repeated characters / blocks | `aaabbb`, `abcabc` | -15 |
| Years / dates | `1999`, `2024` | -10 |
| Short length, few character classes | `kqzmwrtb` | lower base score + tips |

Scoring: up to 60 points for length, 16 for character classes (lower/upper/digits/symbols)
and 12 for character variety, minus the penalties above.

| Score | Grade | Label |
| --- | --- | --- |
| 75-100 | A | Strong |
| 60-74 | B | Good |
| 45-59 | C | Fair |
| 28-44 | D | Weak |
| 0-27 | F | Very Weak |

The entropy value is a **heuristic** estimate: `length x log2(character pool)` reduced for
each detected pattern (and capped for common passwords), with a crack time assuming
10^10 guesses/second against a fast offline hash. Treat it as guidance, not an audit proof.

## Requirements

- Python 3.8+ (no third-party packages)

## Usage

```bash
# Audit one password (typed hidden, not echoed)
python pass_audit.py

# Generate a 24-character random password
python pass_audit.py --generate --length 24

# Generate a 6-word passphrase with a 2-digit suffix
python pass_audit.py --generate --passphrase --words 6 --separator "-"

# Bulk audit a list of candidate passwords (one per line)
python pass_audit.py --file wordlist.txt

# Save the single-password audit as JSON (metrics and feedback only)
python pass_audit.py --json report.json
```

### Example output

```text
Password Strength Audit
----------------------------------------------
Length         : 9 characters
Character sets : lowercase, uppercase, digits, symbols
Entropy (est.) : 49.1 bits
Score          : 29/100  (Grade D - Weak)
Offline crack  : ~3.5 days at 10^10 guesses/s
----------------------------------------------
Feedback:
  - Avoid dictionary words ('password') - they are cracked quickly even when symbols or numbers are swapped in.
  - Use at least 12-16 characters; a passphrase of 4-6 unrelated words is easy to remember and hard to crack.
```

Bulk mode:

```text
Bulk password audit - 3 entries (passwords are NOT printed or stored)
  #  len  score  grade  label      notes
--------------------------------------------------------------------
  1    8      0  F      Very Weak  This is one of the most common passwords
  2   16     76  A      Strong
  3   12     26  F      Very Weak  Avoid sequences like 'abcdefgh', '1234'
--------------------------------------------------------------------
Average score: 34.0/100 | grades: A: 1, F: 2
[!] 2 of 3 password(s) are Weak or Very Weak - replace them.
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- [ ] Optional passphrase dictionary scoring (larger word list)
- [ ] Rule to reject passwords containing the username/hostname
- [ ] CSV export for bulk mode

## Good password hygiene

- Use a **password manager** and unique passwords for every account.
- Prefer long passphrases (4-6 random words) or 16+ character random passwords.
- Turn on **multi-factor authentication (MFA)** everywhere it is offered.
- Check whether your accounts appear in known breaches (e.g. Have I Been Pwned) and rotate leaked passwords.

## Disclaimer

This tool is for education and checking your own passwords. The scoring is heuristic and
the crack-time figure is an illustration, not a guarantee.

## License

Released under the [MIT License](LICENSE).
