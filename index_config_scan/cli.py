"""Command line: python3 -B -m index_config_scan --root DIR [--internal-scope @S ...] [--internal-prefix P ...] [--json]."""

import json
import os
import sys
from typing import Callable, Dict, List, Optional, TextIO, Tuple

from .scan import CHECKS, Finding, ScanError, Source, scan

USAGE = "expected --root DIR [--internal-scope @SCOPE ...] [--internal-prefix PREFIX ...] [--json]"
NAMES = ("pip.conf", "pip.ini", "pyproject.toml", "uv.toml", ".npmrc", ".yarnrc.yml", "nuget.config", "package.json")
SKIP_DIRS = ("node_modules", ".git", "__pycache__")
MAX_FILE = 1048576
MAX_FILES = 2000
ECOSYSTEMS = ("pip", "uv", "npm", "yarn", "nuget")


def wanted(name: str) -> bool:
    low = name.lower()
    return low in NAMES or (low.startswith("requirements") and low.endswith(".txt"))


def load_tree(root: str) -> Dict[str, bytes]:
    """Read the known config files under root (no symlinks followed). Raise ScanError on limits."""
    files: Dict[str, bytes] = {}
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(names):
            path = os.path.join(folder, name)
            if not wanted(name) or os.path.islink(path):
                continue
            if len(files) >= MAX_FILES:
                raise ScanError("more than %d config files" % MAX_FILES)
            if os.path.getsize(path) > MAX_FILE:
                raise ScanError("%s is larger than %d bytes" % (name, MAX_FILE))
            with open(path, "rb") as handle:
                files[os.path.relpath(path, root).replace(os.sep, "/")] = handle.read()
    return files


def parse_args(argv: List[str]) -> Optional[Tuple[str, List[str], List[str], bool]]:
    root: Optional[str] = None
    scopes: List[str] = []
    prefixes: List[str] = []
    as_json = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--json":
            as_json = True
            i += 1
        elif arg in ("--root", "--internal-scope", "--internal-prefix") and i + 1 < len(argv):
            value = argv[i + 1]
            if arg == "--root":
                if root is not None:
                    return None
                root = value
            elif arg == "--internal-scope":
                if not value.startswith("@") or len(value) < 2:
                    return None
                scopes.append(value)
            else:
                if not value:
                    return None
                prefixes.append(value)
            i += 2
        else:
            return None
    if root is None:
        return None
    return root, scopes, prefixes, as_json


def source_line(s: Source) -> str:
    return "source %s %s: %s (%s:%d)%s" % (s.ecosystem, s.order, s.target, s.file, s.line, " - " + s.note if s.note else "")


def main(argv: List[str], out: Optional[TextIO] = None, err: Optional[TextIO] = None,
         loader: Callable[[str], Dict[str, bytes]] = load_tree) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    parsed = parse_args(argv)
    if parsed is None:
        err.write("error: %s\n" % USAGE)
        return 2
    root, scopes, prefixes, as_json = parsed
    try:
        if loader is load_tree and not os.path.isdir(root):
            raise ScanError("--root is not a directory")
        try:
            files = loader(root)
        except OSError:
            raise ScanError("cannot read the config files")
        result = scan(files, scopes, prefixes)
    except ScanError as exc:
        err.write("error: %s\n" % exc)
        return 2
    sources = sorted(result.sources, key=lambda s: (ECOSYSTEMS.index(s.ecosystem), s.file))
    counts = {check: sum(1 for f in result.findings if f.check == check) for check in CHECKS}
    if as_json:
        out.write(json.dumps({
            "findings": [f._asdict() for f in result.findings],
            "sources": [s._asdict() for s in sources],
            "summary": counts,
        }, indent=2) + "\n")
    else:
        for f in result.findings:
            out.write("%s %s:%d: %s: %s\n" % f)
        for s in sources:
            out.write(source_line(s) + "\n")
        out.write("summary " + " ".join("%s=%d" % (c, counts[c]) for c in CHECKS) + "\n")
    return 1 if any(f.severity == "error" for f in result.findings) else 0


def main_cli() -> int:
    return main(sys.argv[1:])
