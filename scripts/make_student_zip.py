"""
scripts/make_student_zip.py — Build the student-facing project zip.

Usage (from the project root):
    python scripts/make_student_zip.py [output.zip]

If no output path is given, writes to ../cis5560-project.zip.
Contents are nested under a top-level cis5560-project/ directory inside the zip.
"""

import sys
import os
import zipfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Files to include (paths relative to the project root)
# ---------------------------------------------------------------------------
INCLUDE = [
    # Spec
    "spec.md",

    # Provided infrastructure — do not modify
    "crypto_utils.py",
    "chain_utils.py",
    "models.py",

    # Student implementation stubs
    "address.py",
    "transaction.py",
    "validator.py",
    "wallet.py",

    # Project setup
    "requirements.txt",

    # Student-facing test suite
    "tests/__init__.py",
    "tests/conftest.py",
    "tests/test_micro.py",
]

INNER_DIR = "cis5560-project"


def main():
    project_root = Path(__file__).resolve().parent.parent

    if len(sys.argv) > 1:
        output = Path(sys.argv[1]).resolve()
    else:
        output = project_root.parent / "cis5560-project.zip"

    # Sanity check: all expected files must exist.
    missing = [f for f in INCLUDE if not (project_root / f).exists()]
    if missing:
        print("ERROR: the following expected files are missing:")
        for f in missing:
            print(f"  {f}")
        sys.exit(1)

    # Build the zip.
    output.unlink(missing_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE:
            zf.write(project_root / rel, arcname=f"{INNER_DIR}/{rel}")

    # Report contents.
    print(f"Written: {output}\n")
    print("Contents:")
    with zipfile.ZipFile(output) as zf:
        for name in zf.namelist():
            print(f"  {name}")

    # Warn about any .py / .md / .txt / .json files in the root that were
    # not explicitly included, so nothing is accidentally omitted.
    print("\nFiles in project root NOT included (verify these are intentional):")
    patterns = ["*.py", "*.md", "*.txt", "*.json"]
    included_set = set(INCLUDE)
    for pattern in patterns:
        for path in sorted(project_root.glob(pattern)):
            rel = path.relative_to(project_root).as_posix()
            if rel not in included_set:
                print(f"  (excluded) {rel}")


if __name__ == "__main__":
    main()
