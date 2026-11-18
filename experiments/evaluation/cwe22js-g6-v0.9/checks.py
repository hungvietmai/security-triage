"""Independent safety checks of rule G6: one check per multer storage configuration, copies collapsed.

    python -I artifacts/cwe22js-eval/rule/checks.py survey CASES_JSON ARCHIVE_DIR   # text survey, no CodeQL

A check is the set of multer configurations a proof relied on (the `multer(...)` and `diskStorage(...)` calls
the evidence message lists). Two configurations are the same check when their text is the same after
`normalize`: comments and white space dropped, every string, template and number literal replaced by one
placeholder, and every identifier that is neither a property name (after `.` or before `:`) nor a well-known
module or global renamed by order of first appearance. So copied code, code that differs only in a directory
name or a variable name, and the same snippet in two repositories all count once. `signature` turns the
configurations of one database into one key.
"""

import io
import json
import re
import sys
import tarfile
from pathlib import Path

KEEP = {
    "multer", "diskStorage", "memoryStorage", "path", "fs", "os", "crypto", "url", "uuid", "nanoid", "Date",
    "Math", "process", "require", "module", "exports", "__dirname", "__filename", "import", "meta", "new",
    "function", "return", "const", "let", "var", "if", "else", "null", "true", "false", "undefined", "async",
    "await", "export", "default", "from", "this", "typeof", "throw", "Error", "String", "Number", "JSON",
}
RELEVANT = ("dest", "storage", "destination", "filename", "preservePath")
TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/"                      # comments
    r"|`(?:\\.|[^`\\])*`"                       # template literal (whole, contents dropped)
    r"|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\""  # strings
    r"|\d[\d_.eExXa-fA-F]*"                     # numbers
    r"|[A-Za-z_$][\w$]*"                        # identifiers
    r"|=>|\.\.\.|[^\s\w]",                      # punctuation
    re.S,
)


def normalize(text):
    tokens = [t for t in TOKEN.findall(text) if not t.startswith(("//", "/*"))]
    names, out = {}, []
    for index, token in enumerate(tokens):
        if token[0] in "'\"`":
            out.append("S")
        elif token[0].isdigit():
            out.append("N")
        elif re.match(r"[A-Za-z_$]", token):
            before = tokens[index - 1] if index else ""
            after = tokens[index + 1] if index + 1 < len(tokens) else ""
            shorthand = token in RELEVANT and before in ("{", ",") and after in (",", "}")
            if token in KEEP or shorthand or before == "." or (after == ":" and before in ("{", ",")):
                out.append(token)
            else:
                out.append(names.setdefault(token, f"V{len(names) + 1}"))
        else:
            out.append(token)
    return " ".join(out)


def call_text(lines, start):
    """The call starting on line `start` (1-based): from that line until its parentheses close."""
    depth, seen, taken = 0, False, []
    for line in lines[start - 1:start + 79]:
        taken.append(line)
        for char in line:
            if char == "(":
                depth, seen = depth + 1, True
            elif char == ")":
                depth -= 1
        if seen and depth <= 0:
            break
    return "\n".join(taken)


def relevant(normalized):
    """The parts of a normalized configuration a proof reads: dest, storage, destination, filename.

    Limits, file filters and other keys are left out, so two configurations that differ only there are one
    check. A call with none of those keys (`multer()`) keeps its whole text.
    """
    tokens = normalized.split(" ")
    parts = []
    for index, token in enumerate(tokens):
        after = tokens[index + 1] if index + 1 < len(tokens) else ""
        before = tokens[index - 1] if index else ""
        if token in RELEVANT and after in (",", "}") and before in ("{", ","):
            parts.append(token)  # shorthand: `{ storage }`
            continue
        if token in RELEVANT and after == ":" and (index == 0 or before in ("{", ",")):
            depth, end = 0, index + 2
            while end < len(tokens):
                if tokens[end] in ("(", "{", "["):
                    depth += 1
                elif tokens[end] in (")", "}", "]"):
                    if depth == 0:
                        break
                    depth -= 1
                elif tokens[end] == "," and depth == 0:
                    break
                end += 1
            parts.append(" ".join(tokens[index:end]))
    return " ; ".join(sorted(parts)) if parts else normalized


def signature(configs):
    """One key for the configurations of a database: the relevant parts of each, as a sorted set."""
    return " || ".join(sorted({relevant(normalize(text)) for text in configs}))


def survey(cases_json, archive_dir):
    cases = json.loads(Path(cases_json).read_text(encoding="utf-8"))["cases"]
    report = []
    for case in cases:
        for role, snapshot in case["snapshots"].items():
            archive = Path(archive_dir) / snapshot["archive"]
            configs = []
            with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as bundle:
                for item in bundle:
                    if not item.isfile() or "node_modules" in item.name.split("/"):
                        continue
                    if not item.name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
                        continue
                    text = bundle.extractfile(item).read().decode("utf-8", errors="replace")
                    if "multer" not in text:
                        continue
                    lines = text.splitlines()
                    for number, line in enumerate(lines, 1):
                        if re.search(r"\bmulter\s*\(|\.diskStorage\s*\(|\bdiskStorage\s*\(", line):
                            body = call_text(lines, number)
                            configs.append({"file": item.name.split("/", 1)[1], "line": number, "text": body,
                                            "normalized": normalize(body)})
            for config in configs:
                config["relevant"] = relevant(config["normalized"])
            report.append({"case": case["case"], "role": role, "configs": configs,
                           "signature": signature([c["text"] for c in configs])})
    return report


if __name__ == "__main__":
    if sys.argv[1] == "survey":
        result = survey(sys.argv[2], sys.argv[3])
        sys.stdout.reconfigure(encoding="utf-8")
        print(json.dumps(result, indent=1, ensure_ascii=False))
