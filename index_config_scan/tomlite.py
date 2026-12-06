"""A small TOML reader (tables, arrays of tables, strings, numbers, booleans, arrays, inline tables).

Python before 3.11 has no tomllib, so this subset is read here. Dates and times stay plain text.
Anything it cannot read raises TomlError.
"""

import re
from typing import Any, Dict, List, Tuple


class TomlError(Exception):
    pass


KEY_RE = re.compile(r'\s*("(?:[^"\\]|\\.)*"|\'[^\']*\'|[A-Za-z0-9_-]+)\s*')
BARE_RE = re.compile(r"[^\s,\]}#]+")
NUM_RE = re.compile(r"[+-]?(?:inf|nan|0x[0-9A-Fa-f_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)?|\d{2}:\d{2}:\d{2}")
ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def unescape(raw: str) -> str:
    out, i = "", 0
    while i < len(raw):
        if raw[i] != "\\":
            out, i = out + raw[i], i + 1
            continue
        nxt = raw[i + 1:i + 2]
        if nxt in ESCAPES and nxt:
            out, i = out + ESCAPES[nxt], i + 2
        elif nxt == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", raw[i + 2:i + 6]):
            out, i = out + chr(int(raw[i + 2:i + 6], 16)), i + 6
        elif nxt in ("\n", " ", "\t"):
            i += 1
            while i < len(raw) and raw[i] in " \t\r\n":
                i += 1
        else:
            raise TomlError("bad escape")
    return out


class Reader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def at(self, chars: str) -> bool:
        return self.pos < len(self.text) and self.text[self.pos] in chars

    def skip(self, newlines: bool) -> None:
        white = " \t\r\n" if newlines else " \t\r"
        while self.pos < len(self.text) and (self.text[self.pos] in white or self.text[self.pos] == "#"):
            if self.text[self.pos] == "#":
                while self.pos < len(self.text) and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                self.pos += 1

    def key(self) -> List[str]:
        parts: List[str] = []
        while True:
            m = KEY_RE.match(self.text, self.pos)
            if not m:
                raise TomlError("bad key")
            token = m.group(1)
            parts.append(unescape(token[1:-1]) if token[0] == '"' else token[1:-1] if token[0] == "'" else token)
            self.pos = m.end()
            if not self.at("."):
                return parts
            self.pos += 1

    def string(self) -> str:
        t, p = self.text, self.pos
        for quote in ('"""', "'''"):
            if t.startswith(quote, p):
                end = t.find(quote, p + 3)
                if end == -1:
                    raise TomlError("unterminated string")
                body = t[p + 3:end].lstrip("\r\n") if t[p + 3:p + 4] in ("\r", "\n") else t[p + 3:end]
                self.pos = end + 3
                return unescape(body) if quote == '"""' else body
        i = p + 1
        while i < len(t) and t[i] != t[p] and t[i] != "\n":
            i += 2 if t[i] == "\\" and t[p] == '"' else 1
        if i >= len(t) or t[i] != t[p]:
            raise TomlError("unterminated string")
        self.pos = i + 1
        return unescape(t[p + 1:i]) if t[p] == '"' else t[p + 1:i]

    def value(self) -> Any:
        self.skip(False)
        t, p = self.text, self.pos
        if p >= len(t):
            raise TomlError("missing value")
        if t[p] in "\"'":
            return self.string()
        if t[p] in "[{":
            return self.collection(t[p] == "[")
        m = BARE_RE.match(t, p)
        word = m.group(0) if m else ""
        self.pos = p + len(word)
        if word in ("true", "false"):
            return word == "true"
        if DATE_RE.fullmatch(word):
            return word
        if NUM_RE.fullmatch(word):
            clean = word.replace("_", "")
            try:
                return int(clean, 0) if re.fullmatch(r"[+-]?(0x[0-9A-Fa-f]+|[1-9]\d*|0)", clean) else float(clean)
            except ValueError:
                raise TomlError("bad number")
        raise TomlError("bad value")

    def collection(self, is_array: bool) -> Any:
        closer = "]" if is_array else "}"
        self.pos += 1
        items: List[Any] = []
        table: Dict[str, Any] = {}
        while True:
            self.skip(is_array)
            if self.at(closer):
                self.pos += 1
                return items if is_array else table
            if is_array:
                items.append(self.value())
                self.skip(True)
            else:
                path = self.key()
                self.skip(False)
                if not self.at("="):
                    raise TomlError("bad inline table")
                self.pos += 1
                put(table, path, self.value())
                self.skip(False)
            if self.at(","):
                self.pos += 1
            elif not self.at(closer):
                raise TomlError("bad collection")


def put(table: Dict[str, Any], path: List[str], value: Any) -> None:
    for part in path[:-1]:
        table = table.setdefault(part, {})
        if isinstance(table, list):
            table = table[-1]
        if not isinstance(table, dict):
            raise TomlError("key conflict")
    if path[-1] in table:
        raise TomlError("duplicate key")
    table[path[-1]] = value


def walk(root: Dict[str, Any], path: List[str], array: bool) -> Dict[str, Any]:
    node: Any = root
    for i, part in enumerate(path):
        if array and i == len(path) - 1:
            items = node.setdefault(part, [])
            if not isinstance(items, list):
                raise TomlError("key conflict")
            items.append({})
            return items[-1]
        node = node.setdefault(part, {})
        node = node[-1] if isinstance(node, list) else node
        if not isinstance(node, dict):
            raise TomlError("key conflict")
    return node


def loads(text: str) -> Dict[str, Any]:
    reader = Reader(text)
    root: Dict[str, Any] = {}
    current = root
    seen: List[Tuple[str, ...]] = []
    while True:
        reader.skip(True)
        if reader.pos >= len(text):
            return root
        if reader.at("["):
            array = text.startswith("[[", reader.pos)
            reader.pos += 2 if array else 1
            path = reader.key()
            closer = "]]" if array else "]"
            if not text.startswith(closer, reader.pos):
                raise TomlError("bad table header")
            reader.pos += len(closer)
            if not array and tuple(path) in seen:
                raise TomlError("duplicate table")
            seen.append(tuple(path))
            current = walk(root, path, array)
        else:
            path = reader.key()
            if not reader.at("="):
                raise TomlError("expected =")
            reader.pos += 1
            put(current, path, reader.value())
        reader.skip(False)
        if reader.pos < len(text) and text[reader.pos] != "\n":
            raise TomlError("junk after value")
