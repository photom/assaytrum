"""Write the notes of a release from CHANGELOG.md, and print its version.

The version is the one in Cargo.toml. The script stops with an error when the
repository isn't ready for a release of it (REP-006):

- The version isn't three numbers, such as 0.1.2.
- CHANGELOG.md has no section for the version, or an empty one.
- The section "Unreleased" lists changes. The commit then holds changes that
  the notes of the version leave out.

Usage: python3 -I .github/scripts/release-notes.py NOTES
"""

import re
import sys
import tomllib

MANIFEST = "Cargo.toml"
CHANGELOG = "CHANGELOG.md"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
HEADING = re.compile(r"^## (.+)$", re.MULTILINE)


def read_version():
    """The version that the crates of the workspace share."""
    with open(MANIFEST, "rb") as file:
        return tomllib.load(file)["workspace"]["package"]["version"]


def read_sections():
    """The text of each section of the changelog, by its heading."""
    with open(CHANGELOG, encoding="utf-8") as file:
        parts = HEADING.split(file.read())
    return {name.strip(): text.strip() for name, text in zip(parts[1::2], parts[2::2])}


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: release-notes.py NOTES")
    version = read_version()
    sections = read_sections()
    if not VERSION.fullmatch(version):
        sys.exit(f"{MANIFEST}: the version {version} isn't three numbers")
    if not sections.get(version):
        sys.exit(f"{CHANGELOG}: no changes in a section with the heading {version}")
    if sections.get("Unreleased"):
        sys.exit(f"{CHANGELOG}: the section Unreleased has changes that {version} leaves out")
    with open(sys.argv[1], "w", encoding="utf-8") as file:
        file.write(sections[version] + "\n")
    print(version)


if __name__ == "__main__":
    main()
