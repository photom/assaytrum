"""Check that the modules of the assaytrum crate keep to their layers.

The table "Modules of the assaytrum crate" in docs/reference/design/modules.md
gives the layer and the bounded context of each module. The script follows
the `mod` declarations from lib.rs and checks these rules (ADR 0143):

- The table lists the modules that lib.rs declares, and no others.
- A module uses its own layer and the layers below it, never one above.
- A supporting context and a protocol context use no other context of their
  layer.
- No two modules use each other, directly or through further modules.

A use is any path from the crate root or from a parent module, in a `use`
declaration or in an expression. A name that lib.rs exports counts as a use
of the module that holds it. Tests and imports for doc comments don't count.
The module `fuzz` is outside the layers: it may use any module, and no module
uses it (ADR 0069).

Usage: python3 -I .github/scripts/check-layers.py
"""

import os
import re
import sys

SOURCES = "crates/assaytrum/src"
TABLE = "docs/reference/design/modules.md"
TABLE_HEADER = "| Module | Layer | Context |"
LAYERS = ["Kernel", "Supporting", "Protocol", "Application", "Adapters"]
ONE_CONTEXT = {"Supporting", "Protocol"}
OUTSIDE = "fuzz"
TOKEN = re.compile(
    r"""//[^\n]*
    | (?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes)
    | (?:b|c)?"(?:[^"\\]|\\.)*"
    | b?'(?:[^'\\\n]|\\[^\n]*?)'
    | '\w+
    | (?:r\#)?\w+
    | ::
    | \S""",
    re.VERBOSE | re.DOTALL,
)
LITERAL = re.compile(r"""//|(?:b|c)?r?\#*"|b?'""")
NAME = re.compile(r"\w+")
OPEN = {"(": ")", "[": "]", "{": "}"}
ITEMS = {
    "async", "const", "enum", "extern", "fn", "impl", "macro_rules", "mod", "pub", "static",
    "struct", "trait", "type", "union", "unsafe", "use",
}


def tokens_of(path):
    """Gives the tokens of a Rust file with their lines, without comments
    and literals."""
    with open(path, encoding="utf-8") as file:
        text = file.read()
    tokens = []
    position = 0
    line = 1
    while position < len(text):
        if text.startswith("/*", position):
            end = comment_end(text, position)
        else:
            match = TOKEN.match(text, position)
            if match is None:
                end = position + 1
            else:
                end = match.end()
                if LITERAL.match(match.group()) is None:
                    tokens.append((match.group(), line))
        line += text.count("\n", position, end)
        position = end
    return tokens


def comment_end(text, position):
    depth = 0
    while position < len(text):
        if text.startswith("/*", position):
            depth += 1
            position += 2
        elif text.startswith("*/", position):
            depth -= 1
            position += 2
            if depth == 0:
                return position
        else:
            position += 1
    return position


def word(tokens, index):
    if index < len(tokens):
        return tokens[index][0]
    return ""


def group_end(tokens, index):
    """Gives the index after the bracket that closes the one at `index`."""
    depth = 0
    while index < len(tokens):
        if word(tokens, index) in OPEN:
            depth += 1
        elif word(tokens, index) in OPEN.values():
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return index


def item_end(tokens, index):
    """Gives the index after the item, field or statement at `index`."""
    while word(tokens, index) == "#":
        index = group_end(tokens, index + 1)
    is_item = word(tokens, index) in ITEMS
    while index < len(tokens):
        token = word(tokens, index)
        if token in OPEN.values():
            return index
        if token == ";" or (token == "," and not is_item):
            return index + 1
        if token in OPEN:
            index = group_end(tokens, index)
            if token == "{" and word(tokens, index) not in {";", ","}:
                return index
        else:
            index += 1
    return index


def is_left_out(tokens, index):
    """Tells whether the attribute at `index` keeps its item for tests or
    for rustdoc."""
    end = group_end(tokens, index + 1)
    condition = "".join([token for token, _ in tokens[index + 2:end - 1]])
    return condition in {"cfg(test)", "cfg(doc)"} or condition.startswith("cfg(all(test,")


def read_tree(tokens, index, start, found):
    """Adds the paths of the use tree or path at `index` to `found`, each
    with its last name or its alias. Gives the index after it."""
    path = list(start)
    line = tokens[index][1]
    while index < len(tokens):
        token = word(tokens, index)
        if token == "{":
            index += 1
            while word(tokens, index) not in {"}", ""}:
                index = read_tree(tokens, index, path, found)
                if word(tokens, index) == ",":
                    index += 1
            return index + 1
        if token != "*" and NAME.fullmatch(token) is None:
            break
        path.append(token)
        index += 1
        if word(tokens, index) != "::":
            break
        index += 1
    name = path[-1]
    if word(tokens, index) == "as":
        name = word(tokens, index + 1)
        index += 2
    found.append((path, name, line))
    return index


def absolute(path, module):
    """Turns a path that starts with `crate`, `self` or `super` into one
    from the crate root."""
    if path[0] == "crate":
        return path[1:]
    base = list(module)
    rest = list(path)
    while len(rest) > 0 and rest[0] in {"self", "super"}:
        if rest[0] == "super" and len(base) > 0:
            base.pop()
        rest.pop(0)
    return base + rest


def read_module(path, directory, module, uses, children):
    """Collects the paths that a file uses, and the files of its modules."""
    tokens = tokens_of(path)
    inline = []
    depth = 0
    index = 0
    while index < len(tokens):
        token = word(tokens, index)
        here = module + [name for name, _ in inline]
        if token == "#" and word(tokens, index + 1) == "[":
            if is_left_out(tokens, index):
                index = item_end(tokens, index)
            else:
                index = group_end(tokens, index + 1)
            continue
        if token == "mod" and word(tokens, index + 2) == ";":
            children.append((directory, here + [word(tokens, index + 1)]))
            index += 3
            continue
        if token == "mod" and word(tokens, index + 2) == "{":
            inline.append((word(tokens, index + 1), depth))
            index += 2
            continue
        if (
            token in {"crate", "self", "super"}
            and word(tokens, index + 1) == "::"
            and word(tokens, index - 1) != "::"
        ) or (token == "crate" and word(tokens, index + 1) == "as"):
            found = []
            index = read_tree(tokens, index, [], found)
            for used, _, line in found:
                uses.append((path, line, here, absolute(used, here)))
            continue
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if len(inline) > 0 and inline[-1][1] == depth:
                inline.pop()
        index += 1


def read_crate():
    """Gives every use in the crate, the modules that lib.rs declares, and
    the module of each name that it exports."""
    uses = []
    root = os.path.join(SOURCES, "lib.rs")
    children = []
    read_module(root, SOURCES, [], [], children)
    declared = [module[0] for _, module in children]
    while len(children) > 0:
        directory, module = children.pop()
        file = os.path.join(directory, *module) + ".rs"
        read_module(file, directory, module, uses, children)
    return uses, declared, exports_of(root)


def exports_of(root):
    tokens = tokens_of(root)
    found = []
    for index in range(len(tokens)):
        if word(tokens, index) == "pub" and word(tokens, index + 1) == "use":
            read_tree(tokens, index + 2, [], found)
    exports = {}
    for path, name, _ in found:
        exports[name] = path[0]
    return exports


def read_table():
    """Gives the layer and the context of each module."""
    places = {}
    in_table = False
    with open(TABLE, encoding="utf-8") as file:
        for line in file:
            if line.startswith(TABLE_HEADER):
                in_table = True
            elif in_table and not line.startswith("|"):
                in_table = False
            elif in_table and not line.startswith("|--"):
                cells = [cell.strip() for cell in line.split("|")]
                places[cells[1].strip("`")] = (cells[2], cells[3])
    return places


def problem_of(module, target, places):
    """Gives the rule that a use breaks, if any."""
    layer, context = places[module]
    target_layer, target_context = places[target]
    text = "`" + module + "` (" + layer + ") uses `" + target + "` (" + target_layer + ")"
    if LAYERS.index(target_layer) > LAYERS.index(layer):
        return text + ", a layer above"
    if target_layer == layer and layer in ONE_CONTEXT and target_context != context:
        return text + ", another context"
    return None


def cycle_from(module, graph):
    """Gives a chain of uses that leads from a module back to it."""
    chains = [[module]]
    seen = set()
    while len(chains) > 0:
        chain = chains.pop(0)
        for target in sorted(graph.get(chain[-1], set())):
            if target == module:
                return chain + [module]
            if target not in seen:
                seen.add(target)
                chains.append(chain + [target])
    return None


def table_problems(places, declared):
    problems = []
    if len(places) == 0:
        problems.append(TABLE + ": the table of the modules is missing")
    for module in declared:
        if module != OUTSIDE and module not in places:
            problems.append(TABLE + ": `" + module + "` isn't in the table")
    for module, (layer, _) in places.items():
        if module not in declared:
            problems.append(TABLE + ": lib.rs declares no module `" + module + "`")
        if layer not in LAYERS:
            problems.append(TABLE + ": `" + module + "` has an unknown layer: " + layer)
    return problems


def main(arguments):
    if len(arguments) != 0:
        print(__doc__, file=sys.stderr)
        return 2

    places = read_table()
    uses, declared, exports = read_crate()
    problems = table_problems(places, declared)
    if len(problems) > 0:
        print("\n".join(problems))
        return 1

    graph = {}
    checked = 0
    for path, line, here, used in uses:
        module = here[0]
        if module == OUTSIDE:
            continue
        target = None
        if len(used) > 0:
            target = used[0]
        if target not in places:
            target = exports.get(target)
        if target == module:
            continue
        checked += 1
        if target not in places:
            problem = "no module of the table"
        else:
            problem = problem_of(module, target, places)
            graph.setdefault(module, set()).add(target)
        if problem is not None:
            name = "crate::" + "::".join(used)
            problems.append(path + ":" + str(line) + ": " + name + ": " + problem)
    for module in sorted(graph):
        chain = cycle_from(module, graph)
        # The first module by name reports the cycle for the others in it.
        if chain is not None and min(chain) == module:
            problems.append("modules use each other: " + " -> ".join(chain))
    for problem in problems:
        print(problem)
    print("modules: " + str(len(places)) + ", uses checked: " + str(checked)
          + ", problems: " + str(len(problems)))
    if len(problems) == 0:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
