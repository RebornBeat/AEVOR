#!/usr/bin/env python3
"""Fails if a document speaks again of a validator as the home of an account, a payment or an object.

An object is locked in a lane, and whoever it belongs to unlocks it by signing. No validator holds, locks or controls
it (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.4). For five days the record said otherwise, because a sentence of a
model had been taken for the design (CHECKLIST, Part F, TOP OFFENSE NO. 4). This keeps the wording from coming back.

It reads every document that describes the design as it is. Those that keep history word for word are left out: the
checklist, the changelog, the Eternal Review, the log of removals, and the older reviews with a notice on top.
A line that tells what was said before, and says so, may name it: it carries one of the words in TOLD.
Run it from the root of the repository: python3 tools/design_words.py
"""
import pathlib, re, sys

DESIGN = ["README.md", "WHITEPAPER.md", "docs/MASTER_PROMPT.md", "docs/review/29_CANONICAL_DESIGN_RECORD.md", "docs/review/35_ALGORITHMS.md"]
GUIDES = "docs/guides"
HISTORY = ("09.xx-removal-and-deprecation-log.md",)
WRONG = [
    r"\bhomes? of (?:an?|the|your|every|each|its|their)? ?(?:accounts?|sender|receiver|payee|payments?|objects?|contracts?|partitions?)",
    r"\b(?:account|sender|receiver|payee|payment|object|contract|partition|money)(?:'s|s')? home\b",
    r"\bhome lanes?\b", r"\bis home to\b", r"\bone home for\b", r"\bone home each\b", r"\bbetween homes\b", r"\bfrom home to home\b",
    r"\banother home (?:goes|gets|locked)\b", r"\bat home with it\b", r"\bone home (?:at a time|has the word)\b", r"\bsingle writers?, the homes\b",
    r"\bonly (?:the|its) home may\b", r"\btable of homes\b", r"\bmoved homes?\b", r"\bhomes? (?:that )?moved?\b",
]
TOLD = re.compile(r"This (?:also )?(?:said|named|is about|was about)|this (?:also )?said|said \*|Until 2026-12-28|Until the evening of 2026-12-28|until 2026-12-28|What this (?:section )?said before|the model's|☐ (?:Today|today)|today (?:every|its)|Today (?:every|this)|goes? with §1\.4|went with|⚠|TOP OFFENSE NO\. 4", re.I)


def main():
    files = [pathlib.Path(f) for f in DESIGN] + sorted(pathlib.Path(GUIDES).rglob("*.md"))
    found = 0
    for file in files:
        if file.name in HISTORY:
            continue
        for number, line in enumerate(file.read_text().split("\n"), 1):
            text = re.sub(r"`[^`]*`", "", line)  # names of tests and functions keep the old words until the code follows
            for wrong in WRONG:
                hit = re.search(wrong, text, re.I)
                if hit and not TOLD.search(line):
                    found += 1
                    print(f"{file}:{number}: \"{hit[0]}\": an object is locked in a lane, no validator is its home")
    print("the words are right" if not found else f"{found} to put right")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
