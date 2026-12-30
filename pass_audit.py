#!/usr/bin/env python3
"""pass_audit.py - offline password strength auditor and passphrase generator.

Everything runs locally: passwords are never sent anywhere, never written to
disk and never logged. Use it to check your own passwords, to audit a list of
candidate passwords for a lab, or to generate strong random secrets.

This is a heuristic auditor for learning - not a replacement for a password
manager (use one!) or a full entropy estimator like zxcvbn.
"""
from __future__ import annotations

import argparse
import getpass
import json
import math
import re
import secrets
import sys
from dataclasses import asdict, dataclass
from typing import List, Optional, Sequence

__version__ = "1.0.0"

OFFLINE_GUESSES_PER_SECOND = 1e10  # illustrative: modern GPU rig against a fast hash

COMMON_PASSWORDS = frozenset({
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
    "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
    "696969", "shadow", "master", "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "121212", "000000", "qazwsx",
    "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter",
    "buster", "soccer", "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou",
    "2000", "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars",
    "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass", "maggie",
    "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer",
    "love", "ashley", "nicole", "chelsea", "matthew", "access", "yankees", "987654321",
    "dallas", "austin", "thunder", "taylor", "matrix", "william", "corvette", "hello",
    "martin", "heather", "secret", "merlin", "diamond", "1234qwer", "gfhjkm", "hammer",
    "silver", "222222", "88888888", "anthony", "justin", "test", "bailey", "q1w2e3r4t5",
    "patrick", "internet", "scooter", "orange", "11111", "golfer", "cookie", "richard",
    "samantha", "bigdog", "guitar", "jackson", "whatever", "mickey", "chicken", "sparky",
    "snoopy", "maverick", "phoenix", "camaro", "sexy", "peanut", "morgan", "welcome",
    "falcon", "cowboy", "ferrari", "samsung", "andrea", "smokey", "steelers", "joseph",
    "mercedes", "dakota", "arsenal", "eagles", "melissa", "boomer", "booboo", "spider",
    "nascar", "monster", "tigers", "yellow", "xxxxxx", "123123123", "gateway", "marina",
    "diablo", "bulldog", "qwer1234", "compaq", "purple", "hardcore", "banana", "junior",
    "hannah", "123654", "porsche", "lakers", "iceman", "money", "cowboys", "987654",
    "london", "tennis", "999999", "ncc1701", "coffee", "scooby", "0000", "miller",
    "boston", "q1w2e3r4", "fuckoff", "brandon", "yamaha", "chester", "mother", "forever",
    "johnny", "edward", "333333", "oliver", "redsox", "player", "nikita", "knight",
    "fender", "barney", "midnight", "please", "brandy", "chicago", "badboy", "iwantu",
    "slayer", "rangers", "charles", "angel", "flower", "bigdaddy", "rabbit", "wizard",
    "bigdick", "jasper", "enter", "rachel", "chris", "steven", "winner", "adidas",
    "victoria", "natasha", "1q2w3e4r", "jasmine", "winter", "prince", "panties", "marine",
    "ghbdtn", "fishing", "cocacola", "casper", "james", "232323", "raiders", "888888",
    "marlboro", "gandalf", "asdfasdf", "crystal", "87654321", "12344321", "sexsex",
    "golden", "blowme", "bigtits", "8675309", "panther", "lauren", "angela", "bitch",
    "spanky", "thx1138", "angels", "madison", "winston", "shannon", "mike", "toyota",
    "blowjob", "jordan23", "canada", "sophie", "apples", "dick", "tiger", "razz",
    "123abc", "pokemon", "qazxsw", "55555", "qwaszx", "muffin", "johnson", "murphy",
    "cooper", "jonathan", "liverpoo", "david", "danielle", "159357", "jackie", "1990",
    "123456a", "789456", "turtle", "horny", "abcd1234", "scorpion", "qazwsxedc",
    "101010", "rifleman", "sarah", "scott", "321321", "stewart", "killer", "swordfish",
    "qwerty123", "passw0rd", "password1", "password123", "admin", "admin123", "root",
    "toor", "changeme", "letmein123", "welcome1", "welcome123", "p@ssw0rd", "p@ssword",
})

COMMON_WORDS = (
    "password", "admin", "administrator", "welcome", "letmein", "qwerty", "dragon",
    "monkey", "football", "baseball", "soccer", "hockey", "iloveyou", "sunshine",
    "princess", "master", "shadow", "superman", "batman", "michael", "jennifer",
    "jordan", "hunter", "trustno", "whatever", "freedom", "login", "starwars", "hello",
    "charlie", "donald", "flower", "hottie", "loveme", "secret", "security", "hacker",
    "kali", "linux", "root", "toor", "guest", "summer", "winter", "spring", "autumn",
    "computer", "internet", "samsung", "google", "facebook", "youtube", "orange",
    "purple", "yellow", "jackson", "thomas", "robert", "daniel", "george", "andrew",
    "joshua", "pepper", "cheese", "cookie", "coffee", "chicken", "diamond", "phoenix",
    "mustang", "ferrari", "mercedes", "corvette", "chelsea", "liverpool", "arsenal",
    "barcelona", "pokemon", "minecraft", "fortnite", "qazwsx", "zaq12wsx", "pass",
    "word", "love", "money", "angel", "tiger", "ranger", "buster", "thunder", "matrix",
    "killer", "soccer", "hunter", "wizard", "ninja", "pirate", "coffee", "banana",
)

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsx")

PASSWORD_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+[]{};:,.?/"

GENERATOR_WORDS = (
    "admiral", "amber", "anchor", "apple", "arrow", "artist", "atlas", "autumn",
    "badger", "bamboo", "beacon", "berry", "bishop", "bison", "blade", "blaze",
    "bloom", "bonsai", "boulder", "breeze", "bridge", "bronze", "brook", "cactus",
    "candle", "canyon", "cargo", "cedar", "chalk", "cinder", "clover", "cobalt",
    "comet", "compass", "copper", "coral", "cosmos", "cotton", "crane", "crater",
    "crystal", "daisy", "delta", "desert", "dolphin", "donut", "drift", "eagle",
    "ember", "emerald", "falcon", "feather", "fennel", "fern", "fjord", "flint",
    "forest", "fossil", "frost", "galaxy", "garden", "garnet", "gecko", "ginger",
    "glacier", "glider", "granite", "grape", "harbor", "hazel", "heron", "honey",
    "horizon", "iceberg", "indigo", "iris", "island", "ivory", "jade", "jaguar",
    "jasmine", "jigsaw", "jungle", "juniper", "kayak", "kelp", "kernel", "kettle",
    "koala", "lagoon", "lantern", "larch", "lava", "lemon", "leopard", "lichen",
    "lilac", "linen", "lion", "lotus", "lunar", "lynx", "magnet", "mango",
    "maple", "marble", "meadow", "melody", "melon", "mentor", "meteor", "mint",
    "mirror", "mist", "mocha", "monsoon", "moose", "moss", "nectar", "nickel",
    "nimbus", "noble", "nomad", "north", "nutmeg", "oasis", "ocean", "olive",
    "onyx", "opal", "orbit", "orchid", "otter", "oyster", "paddle", "palm",
    "panda", "papaya", "parrot", "pebble", "pecan", "pelican", "penguin", "petal",
    "pine", "pixel", "planet", "plasma", "plum", "polar", "pond", "poppy",
    "prairie", "prism", "puffin", "pumpkin", "quartz", "quill", "rabbit", "raven",
    "reef", "river", "robin", "rocket", "rosemary", "ruby", "rudder", "saffron",
    "sage", "salmon", "sapphire", "satin", "scarlet", "sequoia", "shade", "shark",
    "shell", "sierra", "silver", "slate", "snow", "solar", "sparrow", "spruce",
    "squid", "steam", "stone", "storm", "summit", "sunset", "swan", "syrup",
    "talon", "teak", "tempest", "thistle", "thunder", "tiger", "timber", "topaz",
    "torch", "toucan", "trail", "tulip", "tundra", "turtle", "twilight", "umber",
    "valley", "velvet", "vertex", "violet", "walnut", "walrus", "wave", "whale",
    "wheat", "willow", "window", "winter", "wolf", "wren", "yarrow", "zephyr", "zinc",
)

LEET_TABLE = str.maketrans({
    "@": "a", "0": "o", "1": "i", "3": "e", "$": "s", "5": "s", "7": "t", "4": "a", "!": "i",
})


@dataclass
class AuditResult:
    length: int
    character_classes: List[str]
    entropy_bits: float
    score: int
    grade: str
    label: str
    crack_time: str
    feedback: List[str]


def leet_normalize(text: str) -> str:
    """Lower-case text and undo common symbol/number substitutions."""
    return text.lower().translate(LEET_TABLE)


def find_dictionary_words(password: str) -> List[str]:
    """Common words contained in the password (after leet normalisation)."""
    norm = leet_normalize(password)
    hits: List[str] = []
    for word in sorted(set(COMMON_WORDS), key=len, reverse=True):
        if len(word) >= 4 and word in norm and not any(word in hit for hit in hits):
            hits.append(word)
    return hits


def find_sequences(password: str) -> List[str]:
    """Detect character runs like 'abcd', '1234', '4321' and keyboard rows."""
    low = password.lower()
    hits: List[str] = []
    n = len(low)
    i = 0
    while i < n - 3:
        diff = ord(low[i + 1]) - ord(low[i])
        j = i + 1
        while j + 1 < n and (ord(low[j + 1]) - ord(low[j])) == diff and diff in (1, -1):
            j += 1
        if j - i + 1 >= 4 and low[i:j + 1].isalnum():
            hits.append(password[i:j + 1])
            i = j + 1
        else:
            i += 1
    for row in KEYBOARD_ROWS:
        for candidate in (row, row[::-1]):
            length = len(candidate)
            while length >= 4:
                found = False
                for start in range(0, len(candidate) - length + 1):
                    sub = candidate[start:start + length]
                    if sub in low and not any(sub in hit.lower() or hit.lower() in sub for hit in hits):
                        hits.append(sub)
                        found = True
                if found:
                    break
                length -= 1
    return hits


def find_repeats(password: str) -> List[str]:
    """Detect triple characters and repeated blocks ('abcabc')."""
    hits: List[str] = []
    if re.search(r"(.)\1\1", password):
        hits.append("repeated characters")
    n = len(password)
    for size in range(2, n // 2 + 1):
        if n % size == 0:
            block = password[:size]
            if block * (n // size) == password:
                hits.append(f"repeated block '{block[:12]}'")
                break
    return hits


def format_crack_time(seconds: float) -> str:
    """Human-friendly duration."""
    if seconds < 1:
        return "instantly"
    minutes = seconds / 60
    if minutes < 1:
        return "less than a minute"
    if minutes < 60:
        return f"~{minutes:.0f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"~{hours:.1f} hours"
    days = hours / 24
    if days < 30:
        return f"~{days:.0f} days"
    months = days / 30.44
    if months < 12:
        return f"~{months:.0f} months"
    years = days / 365.25
    if years < 1000:
        return f"~{years:,.0f} years"
    return "over 1,000 years"


def _grade_for(score: int) -> tuple:
    if score >= 75:
        return "A", "Strong"
    if score >= 60:
        return "B", "Good"
    if score >= 45:
        return "C", "Fair"
    if score >= 28:
        return "D", "Weak"
    return "F", "Very Weak"


def audit(password: str) -> AuditResult:
    """Score a single password and explain the result."""
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    has_other = any(ord(c) > 127 for c in password)

    classes: List[str] = []
    if has_lower:
        classes.append("lowercase")
    if has_upper:
        classes.append("uppercase")
    if has_digit:
        classes.append("digits")
    if has_symbol:
        classes.append("symbols")

    pool = 26 * int(has_lower) + 26 * int(has_upper) + 10 * int(has_digit) + 33 * int(has_symbol)
    if has_other:
        pool += 60
    naive_bits = length * math.log2(pool) if length and pool > 0 else 0.0

    if length == 0:
        grade, label = _grade_for(0)
        return AuditResult(0, [], 0.0, 0, grade, label, "instantly", ["Enter a password to audit."])

    lowered = password.lower()
    full_common = lowered in COMMON_PASSWORDS or leet_normalize(password) in COMMON_PASSWORDS
    words = find_dictionary_words(password)
    sequences = find_sequences(password)
    repeats = find_repeats(password)
    years = re.findall(r"(?:19|20)\d{2}", password)

    unique_ratio = len(set(password)) / length
    points = min(length, 20) * 3.0 + len(classes) * 4.0 + unique_ratio * 12.0

    penalty = 0
    feedback: List[str] = []
    if full_common:
        penalty += 100
        feedback.append(
            "This is one of the most common passwords (or an obvious variant) - it would be guessed "
            "instantly. Never use it."
        )
    if words:
        penalty += min(25 * len(words), 50)
        shown = ", ".join(f"'{w}'" for w in words[:3])
        feedback.append(
            f"Avoid dictionary words ({shown}) - they are cracked quickly even when symbols or "
            "numbers are swapped in."
        )
    if sequences:
        penalty += min(15 * len(sequences), 30)
        shown = ", ".join(f"'{s}'" for s in sequences[:2])
        feedback.append(f"Avoid sequences like {shown} - use unrelated characters.")
    if repeats:
        penalty += 15
        feedback.append("Avoid repeated characters or repeated blocks ('aaaa', 'abcabc').")
    if years:
        penalty += 10
        feedback.append(f"Avoid names, dates and years ('{years[0]}').")

    score = max(0, min(100, round(points - penalty)))

    if full_common:
        entropy = min(naive_bits, 8.0)
    else:
        issue_count = len(words) + len(sequences) + len(repeats) + len(years)
        entropy = max(0.0, naive_bits - 10.0 * issue_count)

    if not full_common:
        if length < 12:
            feedback.append(
                "Use at least 12-16 characters; a passphrase of 4-6 unrelated words is easy to "
                "remember and hard to crack."
            )
        if len(classes) < 3:
            feedback.append("Mix lowercase, uppercase, digits and symbols - or make it longer.")

    grade, label = _grade_for(score)
    if score >= 75 and not (words or sequences or repeats or years):
        feedback = [
            "Strong password. Store it in a password manager and enable multi-factor "
            "authentication (MFA) wherever you use it."
        ]
    elif score >= 60 and not (words or sequences or repeats):
        feedback.append("Good password. A longer passphrase would make it even stronger.")

    seconds = (2.0 ** min(entropy, 200)) / 2.0 / OFFLINE_GUESSES_PER_SECOND
    return AuditResult(
        length=length,
        character_classes=classes,
        entropy_bits=round(entropy, 1),
        score=score,
        grade=grade,
        label=label,
        crack_time=format_crack_time(seconds),
        feedback=feedback,
    )


def generate_password(length: int = 20) -> str:
    """Cryptographically secure random password with all character classes."""
    if length < 8:
        raise ValueError("length must be at least 8")
    while True:
        candidate = "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and any(not c.isalnum() for c in candidate)
        ):
            return candidate


def generate_passphrase(words: int = 6, separator: str = "-") -> str:
    """Word-based passphrase with a random two-digit suffix."""
    if words < 3:
        raise ValueError("use at least 3 words")
    if not separator:
        raise ValueError("separator must not be empty")
    chosen = [secrets.choice(GENERATOR_WORDS) for _ in range(words)]
    return separator.join(chosen) + separator + f"{secrets.randbelow(100):02d}"


def random_password_entropy(length: int) -> float:
    return length * math.log2(len(PASSWORD_ALPHABET))


def passphrase_entropy(words: int) -> float:
    return words * math.log2(len(GENERATOR_WORDS)) + math.log2(100)


def format_report(result: AuditResult) -> str:
    lines = ["Password Strength Audit", "-" * 46]
    lines.append(f"Length         : {result.length} characters")
    lines.append(
        "Character sets : " + (", ".join(result.character_classes) if result.character_classes else "none")
    )
    lines.append(f"Entropy (est.) : {result.entropy_bits:.1f} bits")
    lines.append(f"Score          : {result.score}/100  (Grade {result.grade} - {result.label})")
    lines.append(f"Offline crack  : {result.crack_time} at 10^10 guesses/s")
    lines.append("-" * 46)
    lines.append("Feedback:")
    for tip in result.feedback:
        lines.append("  - " + tip)
    return "\n".join(lines)


def audit_file(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = [line.rstrip("\r\n") for line in fh]
    except OSError as exc:
        print(f"[!] Could not read {path}: {exc}", file=sys.stderr)
        return 2
    entries = [line for line in lines if line]
    if not entries:
        print("[!] File is empty - nothing to audit.", file=sys.stderr)
        return 2

    print(f"Bulk password audit - {len(entries)} entries (passwords are NOT printed or stored)")
    print(f"{'#':>3}  {'len':>3}  {'score':>5}  {'grade':<5}  {'label':<9}  notes")
    print("-" * 72)
    grade_counts = {}
    scores = []
    for index, entry in enumerate(entries, 1):
        res = audit(entry)
        scores.append(res.score)
        grade_counts[res.grade] = grade_counts.get(res.grade, 0) + 1
        notes = ""
        if res.score < 60 and res.feedback:
            notes = res.feedback[0].split(" - ")[0]
        print(f"{index:>3}  {res.length:>3}  {res.score:>5}  {res.grade:<5}  {res.label:<9}  {notes[:58]}")
    print("-" * 72)
    average = sum(scores) / len(scores)
    summary = ", ".join(f"{g}: {grade_counts[g]}" for g in sorted(grade_counts))
    print(f"Average score: {average:.1f}/100 | grades: {summary}")
    weak = sum(1 for s in scores if s < 45)
    if weak:
        print(f"[!] {weak} of {len(scores)} password(s) are Weak or Very Weak - replace them.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pass_audit.py",
        description="Offline password strength auditor and passphrase generator. Nothing leaves your machine.",
    )
    parser.add_argument("--generate", action="store_true", help="generate strong password(s) instead of auditing")
    parser.add_argument("-n", "--count", type=int, default=1, help="how many secrets to generate (default: 1)")
    parser.add_argument("--length", type=int, default=20, help="length of generated random passwords (default: 20)")
    parser.add_argument("--passphrase", action="store_true", help="with --generate: word-based passphrase instead")
    parser.add_argument("--words", type=int, default=6, help="number of words for --passphrase (default: 6)")
    parser.add_argument("--separator", default="-", help="word separator for --passphrase (default: '-')")
    parser.add_argument("--file", metavar="FILE", help="audit a file of passwords, one per line (bulk mode)")
    parser.add_argument("--json", metavar="FILE", help="write the audit report as JSON (never includes the password)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.generate:
        if args.count < 1 or args.count > 100:
            parser.error("--count must be between 1 and 100")
        try:
            if args.passphrase:
                bits = passphrase_entropy(args.words)
                for _ in range(args.count):
                    print(generate_passphrase(args.words, args.separator))
            else:
                bits = random_password_entropy(args.length)
                for _ in range(args.count):
                    print(generate_password(args.length))
        except ValueError as exc:
            parser.error(str(exc))
        print(f"\nEstimated entropy per secret: {bits:.1f} bits (generated locally with the secrets module)")
        return 0

    if args.file:
        return audit_file(args.file)

    try:
        password = getpass.getpass("Enter password to audit (hidden): ")
    except (EOFError, KeyboardInterrupt):
        print("\n[!] Cancelled.", file=sys.stderr)
        return 130
    result = audit(password)
    print()
    print(format_report(result))
    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(asdict(result), fh, indent=2)
        except OSError as exc:
            print(f"[!] Could not write JSON file: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
