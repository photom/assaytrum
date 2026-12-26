"""Write the notes of a release from its pull request, and print its version.

The version is the one in Cargo.toml. The notes are the section "Release
notes" in the description of the pull request that made COMMIT. The script
stops with an error when the repository isn't ready for a release (REP-006):

- The version isn't three numbers, such as 0.1.2.
- No merged pull request made the commit.
- The description has no section "Release notes", or an empty one. The newest
  commit is then not the one that prepared the release.

PULLS is the answer of GitHub to the question which pull requests belong to
the commit.

Usage: python3 -I .github/scripts/release-notes.py COMMIT PULLS NOTES
"""

import json
import re
import sys
import tomllib

MANIFEST = "Cargo.toml"
SECTION = "Release notes"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
HEADING = re.compile(r"^## (.+)$", re.MULTILINE)


def read_version():
    """The version that the crates of the workspace share."""
    with open(MANIFEST, "rb") as file:
        return tomllib.load(file)["workspace"]["package"]["version"]


def read_pull(commit, path):
    """The pull request whose merge made the commit, or None."""
    with open(path, encoding="utf-8") as file:
        for pull in json.load(file):
            if pull["merged_at"] and pull["merge_commit_sha"] == commit:
                return pull
    return None


def read_notes(description):
    """The text of the section with the notes, or None."""
    # A description written on GitHub's page has CRLF line ends.
    parts = HEADING.split(description.replace("\r\n", "\n"))
    for name, text in zip(parts[1::2], parts[2::2]):
        if name.strip() == SECTION:
            return text.strip()
    return None


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: release-notes.py COMMIT PULLS NOTES")
    commit, pulls, output = sys.argv[1:]
    version = read_version()
    if not VERSION.fullmatch(version):
        sys.exit(f"{MANIFEST}: the version {version} isn't three numbers")
    pull = read_pull(commit, pulls)
    if pull is None:
        sys.exit(f"no merged pull request made the commit {commit}")
    notes = read_notes(pull["body"] or "")
    if not notes:
        sys.exit(f"pull request {pull['number']} has no text under the heading '{SECTION}'")
    with open(output, "w", encoding="utf-8") as file:
        file.write(notes + "\n")
    print(version)


if __name__ == "__main__":
    main()
