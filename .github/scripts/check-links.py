"""Check the links in the repository's Markdown documents and doc comments.

A relative link must name a file that exists, and its anchor, if any, must
name a heading of that file as GitHub renders it. A link to the API
reference on GitHub Pages must name a file and an anchor that exist in the
rustdoc output given with --doc (ADR 0052). The doc comments of the Rust
sources link to the documents by their GitHub URL on main, and such a link
must name a file and a heading of the working tree. Other absolute links
are not checked.

A link to a document whose text is an ID, such as SPF-001, must lead to the
home of the ID (ADR 0137): one section, the same for every link with that
ID, whose text holds the ID.

Usage: python3 -I .github/scripts/check-links.py [--doc target/doc]
"""

import os
import re
import sys

PAGES_API = "https://photom.github.io/assaytrum/api/"
REPO_BLOB = "https://github.com/photom/assaytrum/blob/main/"
DOC_COMMENT = re.compile(r"\s*//[/!] ?(.*)")
LINK = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)\)")
HEADING = re.compile(r"(#{1,6}) (.*)")
ID = re.compile(r"[A-Z][A-Z0-9]{1,3}-\d{3}")
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
HTML_ID = re.compile(r'\sid="([^"]+)"')
SKIPPED_DIRS = {".git", "target", "node_modules"}


def slug(heading):
    text = heading.replace("`", "")
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def markdown_sections(path, cache):
    """Gives the text of each section of a document by its anchor. A section
    ends at the next heading of its own level or a higher one."""
    if path in cache:
        return cache[path]
    sections = {}
    open_sections = []
    counts = {}
    in_code = False
    with open(path, encoding="utf-8") as file:
        for line in file:
            if line.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            match = HEADING.match(line)
            if match is not None:
                level = len(match.group(1))
                while open_sections and open_sections[-1][0] >= level:
                    open_sections.pop()
                anchor = slug(match.group(2))
                seen = counts.get(anchor, 0)
                counts[anchor] = seen + 1
                if seen > 0:
                    anchor = anchor + "-" + str(seen)
                sections[anchor] = ""
                open_sections.append((level, anchor))
            for _, anchor in open_sections:
                sections[anchor] += line
    cache[path] = sections
    return sections


def html_ids(path, cache):
    if path in cache:
        return cache[path]
    with open(path, encoding="utf-8") as file:
        ids = set(HTML_ID.findall(file.read()))
    cache[path] = ids
    return ids


def check_api_link(target, doc_dir, html_cache):
    rest = target[len(PAGES_API):]
    path_part, _, anchor = rest.partition("#")
    if doc_dir is None:
        return "an API link, but no --doc directory was given"
    if path_part == "" or path_part.endswith("/"):
        path_part = path_part + "index.html"
    local = os.path.join(doc_dir, path_part)
    if not os.path.isfile(local):
        return "no such page in the rustdoc output: " + path_part
    if anchor != "" and anchor not in html_ids(local, html_cache):
        return "no such anchor in " + path_part + ": " + anchor
    return None


def check_document_link(text, path, anchor, md_cache, homes):
    if not os.path.exists(path):
        return "no such file: " + path
    if not path.endswith(".md"):
        return None
    if anchor != "" and anchor not in markdown_sections(path, md_cache):
        return "no such heading: #" + anchor
    if ID.fullmatch(text) is None:
        return None
    return check_home(text, path, anchor, md_cache, homes)


def check_home(name, path, anchor, md_cache, homes):
    """The first link to an ID sets its home, and the others must agree."""
    if anchor == "":
        return name + " needs a link to the section that holds it"
    if re.search(r"\b" + name + r"\b", markdown_sections(path, md_cache)[anchor]) is None:
        return "that section doesn't hold " + name
    home = path + "#" + anchor
    first = homes.setdefault(name, home)
    if first != home:
        return "another link to " + name + " leads to " + first
    return None


def check_link(text, target, source, doc_dir, caches, homes):
    if target.startswith(PAGES_API):
        return check_api_link(target, doc_dir, caches["html"])
    if target.startswith(REPO_BLOB):
        path, _, anchor = target[len(REPO_BLOB):].partition("#")
        path = os.path.normpath(path)
    else:
        path, _, anchor = target.partition("#")
        if path == "":
            path = os.path.normpath(source)
        else:
            path = os.path.normpath(os.path.join(os.path.dirname(source), path))
    return check_document_link(text, path, anchor, caches["md"], homes)


def files_ending(root, suffix):
    found = []
    for directory, subdirs, files in os.walk(root):
        kept = []
        for name in subdirs:
            if name not in SKIPPED_DIRS:
                kept.append(name)
        subdirs[:] = kept
        for name in files:
            if name.endswith(suffix):
                found.append(os.path.join(directory, name))
    found.sort()
    return found


def doc_comment_lines(path):
    """Gives each doc comment line of a Rust file, outside code blocks, with
    its line number."""
    found = []
    in_code = False
    with open(path, encoding="utf-8") as file:
        lines = file.readlines()
    for number, line in enumerate(lines, start=1):
        match = DOC_COMMENT.match(line)
        if match is None:
            continue
        text = match.group(1)
        if text.startswith("```"):
            in_code = not in_code
            continue
        if not in_code:
            found.append((number, text))
    return found


def markdown_lines(path):
    """Gives each line of a Markdown file outside code blocks, with its line
    number."""
    found = []
    in_code = False
    with open(path, encoding="utf-8") as file:
        lines = file.readlines()
    for number, line in enumerate(lines, start=1):
        if line.startswith("```"):
            in_code = not in_code
            continue
        if not in_code:
            found.append((number, line))
    return found


def links_to_check():
    """Gives each link that this script checks: its file, line, text and
    target."""
    found = []
    for source in files_ending(".", ".md"):
        for number, line in markdown_lines(source):
            for text, target in LINK.findall(line):
                if target.startswith((PAGES_API, REPO_BLOB)) or SCHEME.match(target) is None:
                    found.append((source, number, text, target))
    for source in files_ending(".", ".rs"):
        for number, line in doc_comment_lines(source):
            for text, target in LINK.findall(line):
                if target.startswith(REPO_BLOB):
                    found.append((source, number, text, target))
    return found


def main(arguments):
    doc_dir = None
    if len(arguments) == 2 and arguments[0] == "--doc":
        doc_dir = arguments[1]
    elif len(arguments) != 0:
        print(__doc__, file=sys.stderr)
        return 2

    caches = {"html": {}, "md": {}}
    homes = {}
    problems = 0
    links = links_to_check()
    for source, number, text, target in links:
        problem = check_link(text, target, source, doc_dir, caches, homes)
        if problem is not None:
            problems += 1
            print(source + ":" + str(number) + ": " + target + ": " + problem)
    print("links checked: " + str(len(links)) + ", broken: " + str(problems))
    if problems == 0:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
