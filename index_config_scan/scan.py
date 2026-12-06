"""The parsers and the four rule groups. Everything here works on in-memory text, never on disk."""

import fnmatch
import json
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, NamedTuple, Optional, Tuple

from . import tomlite

CHECKS = ("pip-uv-order", "npm-scopes", "nuget-mapping", "transport-and-secrets")
CRED_KEYS = ("_authtoken", "_auth", "_password")
ENV_RE = re.compile(r"^\$\{[^}]+\}$")
PCT_RE = re.compile(r"^%[^%]+%$")
INI_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*[=:]\s*(.*?)\s*$")
REQ_RE = re.compile(r"^(--index-url|--extra-index-url|-i)(?:=|\s+)(\S+)")
TGZ_RE = re.compile(r"^https?://\S+\.tgz(?:$|[?#])", re.I)
URL_USER_RE = re.compile(r"^(\w[\w+.-]*://)([^/@\s]*)@")


class Finding(NamedTuple):
    check: str
    file: str
    line: int
    severity: str
    message: str


class Source(NamedTuple):
    ecosystem: str
    order: str
    target: str
    file: str
    line: int
    note: str


class ScanError(Exception):
    """An input file cannot be parsed (exit code 2)."""


class Result(NamedTuple):
    findings: List[Finding]
    sources: List[Source]


def redact(url: str) -> str:
    """Hide userinfo, query and fragment, which can carry a token (the parts a URL may hide a secret in)."""
    url = URL_USER_RE.sub(r"\1<userinfo removed>@", url)
    url = re.sub(r"#.*$", "#<fragment removed>", url)
    return re.sub(r"\?[^#]*", "?<query removed>", url)


def host_of(url: str) -> str:
    m = re.match(r"^\w[\w+.-]*://(?:[^/@]*@)?([^/:?#]+)", url)
    return m.group(1).lower() if m else ""


def find_line(text: str, pattern: str, nth: int = 1) -> int:
    seen = 0
    for number, line in enumerate(text.splitlines(), 1):
        if re.search(pattern, line):
            seen += 1
            if seen == nth:
                return number
    return 1


class Scanner:
    def __init__(self, scopes: List[str], prefixes: List[str]) -> None:
        self.scopes = scopes
        self.prefixes = prefixes
        self.findings: List[Finding] = []
        self.sources: List[Source] = []
        self.npm_scope_hosts: Dict[str, Tuple[str, str, int]] = {}

    def add(self, check: str, file: str, line: int, severity: str, message: str) -> None:
        self.findings.append(Finding(check, file, line, severity, message))

    def url(self, url: str, file: str, line: int, key: str, allowed_by: Optional[str] = None) -> None:
        """Check one registry or index URL for plain HTTP and an embedded password."""
        if url.lower().startswith("http://"):
            if allowed_by:
                self.add("transport-and-secrets", file, line, "warning", "%s is a plain-HTTP URL, allowed by %s" % (key, allowed_by))
            else:
                self.add("transport-and-secrets", file, line, "error", "%s is a plain-HTTP URL (%s)" % (key, redact(url)))
        m = URL_USER_RE.match(url)
        if m and ":" in m.group(2) and not ENV_RE.match(m.group(2).split(":", 1)[1]):
            self.add("transport-and-secrets", file, line, "error", "%s has a literal user:password in its URL (value not shown)" % key)

    # ---- pip and uv -------------------------------------------------------------
    def pip_conf(self, file: str, text: str) -> None:
        for number, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if not stripped or stripped[0] in "#;[":
                continue
            m = INI_RE.match(raw)
            if not m:
                continue
            key = m.group(1).lower().replace("_", "-")
            if key == "index-url":
                self.sources.append(Source("pip", "index-url", redact(m.group(2)), file, number, "base index"))
                self.url(m.group(2), file, number, "index-url")
            elif key == "extra-index-url":
                self.extra_pip(file, number, "extra-index-url", m.group(2).split())

    def extra_pip(self, file: str, number: int, key: str, urls: List[str]) -> None:
        self.add("pip-uv-order", file, number, "error",
                 "%s adds a second index that pip searches together with the first, picking the best version; pip's docs call this unsafe for private packages (dependency confusion)" % key)
        for url in urls:
            self.sources.append(Source("pip", "extra-index-url", redact(url), file, number, "searched together with index-url"))
            self.url(url, file, number, key)

    def requirements(self, file: str, text: str) -> None:
        for number, raw in enumerate(text.splitlines(), 1):
            m = REQ_RE.match(re.sub(r"\s+#.*$", "", raw.strip()))
            if not m:
                continue
            if m.group(1) == "--extra-index-url":
                self.extra_pip(file, number, "--extra-index-url", [m.group(2)])
            else:
                self.sources.append(Source("pip", "index-url", redact(m.group(2)), file, number, "base index"))
                self.url(m.group(2), file, number, "--index-url")

    def uv(self, file: str, text: str, is_pyproject: bool) -> None:
        try:
            data = tomlite.loads(text)
        except (tomlite.TomlError, RecursionError):
            raise ScanError("%s is not valid TOML" % file)
        tool = data.get("tool", {}) if is_pyproject else {"uv": data}
        cfg = tool.get("uv", {}) if isinstance(tool, dict) else {}
        if not isinstance(cfg, dict):
            return
        pip_cfg = cfg.get("pip", {}) if isinstance(cfg.get("pip"), dict) else {}
        for scope in (cfg, pip_cfg):
            strategy = scope.get("index-strategy")
            if strategy in ("unsafe-best-match", "unsafe-first-match"):
                line = find_line(text, r"^\s*index-strategy\s*=")
                self.add("pip-uv-order", file, line, "error", 'index-strategy = "%s" lets uv take a higher version from any index, which re-opens dependency confusion' % strategy)
        raw_indexes = cfg.get("index", [])
        indexes = [i for i in (raw_indexes if isinstance(raw_indexes, list) else []) if isinstance(i, dict) and isinstance(i.get("url"), str)]
        header = r"^\s*\[\[(?:tool\.uv\.)?index\]\]"
        ordered: List[Tuple[int, str, str, int, str]] = []
        for position, index in enumerate(indexes, 1):
            line = find_line(text, header, position)
            note = "explicit: used only through [tool.uv.sources]" if index.get("explicit") is True else ""
            rank = 3 if index.get("default") is True else 0
            ordered.append((rank, str(index.get("name", "(unnamed)")), index["url"], line, note))
        for scope in (cfg, pip_cfg):
            extra = scope.get("extra-index-url", [])
            for url in ([extra] if isinstance(extra, str) else extra if isinstance(extra, list) else []):
                ordered.append((1, "extra-index-url", str(url), find_line(text, r"^\s*extra-index-url\s*="), ""))
            if isinstance(scope.get("index-url"), str):
                ordered.append((2, "index-url", scope["index-url"], find_line(text, r"^\s*index-url\s*="), "default index, lowest priority"))
        ordered.sort(key=lambda item: item[0])
        for number, (rank, name, url, line, note) in enumerate(ordered, 1):
            if rank == 3:
                note = (note + "; " if note else "") + "default = true, lowest priority"
            self.sources.append(Source("uv", "%d %s" % (number, name), redact(url), file, line, note))
            self.url(url, file, line, "index " + name)

    # ---- npm and Yarn -----------------------------------------------------------
    def npmrc(self, file: str, text: str) -> None:
        mapped: Dict[str, Tuple[str, int]] = {}
        registry = ("registry.npmjs.org (default)", 0)
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line[0] in ";#" or "=" not in line:
                continue
            key, value = [p.strip() for p in line.split("=", 1)]
            value = value.strip("\"'")
            m = re.match(r"^(@[^:]+):registry$", key)
            if m:
                mapped[m.group(1).lower()] = (value, number)
                self.sources.append(Source("npm", m.group(1), redact(value), file, number, "scope registry"))
                self.url(value, file, number, "%s:registry" % m.group(1))
            elif key == "registry":
                registry = (value, number)
                self.sources.append(Source("npm", "*", redact(value), file, number, "default registry"))
                self.url(value, file, number, "registry")
            base = key.rsplit(":", 1)[-1].lower()
            if base in CRED_KEYS and not ENV_RE.match(value):
                bare = ":" not in key
                self.add("transport-and-secrets", file, number, "error",
                         "%s%s has a literal value (value not shown)%s" % ("bare " if bare else "", key.rsplit(":", 1)[-1], "; npm's docs call a bare auth key bad config" if bare else ""))
        self.scope_report(file, mapped, registry[0])
        for scope, (url, number) in mapped.items():
            self.npm_scope_hosts[scope] = (host_of(url), file, number)

    def yarnrc(self, file: str, text: str) -> None:
        stack: List[Tuple[int, str]] = []
        mapped: Dict[str, Tuple[str, int]] = {}
        registry = ("registry.npmjs.org (default)", 0)
        whitelist: List[str] = []
        entries: List[Tuple[Tuple[str, ...], str, str, int]] = []
        for number, raw in enumerate(text.splitlines(), 1):
            body = re.sub(r"\s+#.*$", "", raw.rstrip())
            if not body.strip() or body.strip().startswith("#"):
                continue
            indent = len(body) - len(body.lstrip())
            item = body.strip()
            while stack and stack[-1][0] >= indent:
                stack.pop()
            path = tuple(k for _, k in stack)
            if item.startswith("- "):
                if path and path[-1] == "unsafeHttpWhitelist":
                    whitelist.append(item[2:].strip().strip("\"'"))
                continue
            m = re.match(r'^("[^"]*"|\'[^\']*\'|[^:]+?)\s*:(?:\s+(.*))?$', item)
            if not m:
                continue
            key = m.group(1).strip("\"'")
            value = (m.group(2) or "").strip().strip("\"'")
            stack.append((indent, key))
            entries.append((path, key, value, number))
        for path, key, value, number in entries:
            if key == "npmRegistryServer" and value:
                if len(path) == 2 and path[0] == "npmScopes":
                    mapped["@" + path[1].lstrip("@").lower()] = (value, number)
                    self.sources.append(Source("yarn", "@" + path[1].lstrip("@"), redact(value), file, number, "scope registry"))
                    name = "npmScopes.%s.npmRegistryServer" % path[1]
                else:
                    registry = (value, number)
                    self.sources.append(Source("yarn", "*", redact(value), file, number, "default registry"))
                    name = "npmRegistryServer"
                allowed = None
                if any(fnmatch.fnmatch(host_of(value), w) for w in whitelist):
                    allowed = "unsafeHttpWhitelist"
                self.url(value, file, number, name, allowed)
            if key in ("npmAuthToken", "npmAuthIdent") and value and not ENV_RE.match(value):
                self.add("transport-and-secrets", file, number, "error", "%s has a literal value (value not shown)" % key)
        self.scope_report(file, mapped, registry[0])
        for scope, (url, number) in mapped.items():
            self.npm_scope_hosts[scope] = (host_of(url), file, number)

    def scope_report(self, file: str, mapped: Dict[str, Tuple[str, int]], registry: str) -> None:
        for scope in self.scopes:
            if scope.lower() not in mapped:
                self.add("npm-scopes", file, 1, "error",
                         "internal scope %s has no registry mapping, so its packages resolve through registry (%s)" % (scope, redact(registry)))

    def lookalikes(self) -> None:
        items = sorted(self.npm_scope_hosts.items())
        for i, (scope_a, (host_a, file_a, line_a)) in enumerate(items):
            for scope_b, (host_b, _, _) in items[i + 1:]:
                if host_a and host_b and host_a != host_b and (host_a.startswith(host_b) or host_b.startswith(host_a)):
                    self.add("npm-scopes", file_a, line_a, "note",
                             "%s maps to %s and %s maps to %s; the hosts differ only by a suffix (a look-alike aid, not a verdict)" % (scope_a, host_a, scope_b, host_b))

    def package_json(self, file: str, text: str) -> None:
        try:
            data = json.loads(text)
        except ValueError:
            raise ScanError("%s is not valid JSON" % file)
        if not isinstance(data, dict):
            return
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, version in deps.items():
                if isinstance(version, str) and TGZ_RE.match(version):
                    line = find_line(text, r'"%s"\s*:' % re.escape(name))
                    self.add("npm-scopes", file, line, "warning", "%s depends on a tarball URL, which skips registry resolution (shape seen in GHSA-q32v-qm2p-gw4w)" % name)

    # ---- NuGet ------------------------------------------------------------------
    def nuget(self, file: str, text: str) -> None:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            raise ScanError("%s is not valid XML" % file)
        sources: Dict[str, Tuple[str, bool]] = {}
        clear = False
        for block in root.iter():
            tag = block.tag.lower()
            if tag == "packagesources":
                for child in block:
                    ctag = child.tag.lower()
                    if ctag == "clear":
                        clear = True
                    elif ctag == "add":
                        key, value = child.get("key", ""), child.get("value", "")
                        insecure = (child.get("allowInsecureConnections") or "").lower() == "true"
                        sources[key] = (value, insecure)
                        line = find_line(text, r'<add\s+key="%s"' % re.escape(key))
                        self.sources.append(Source("nuget", key, redact(value), file, line, "allowInsecureConnections" if insecure else ""))
                        self.url(value, file, line, "source " + key, "allowInsecureConnections=\"true\"" if insecure else None)
            elif tag == "add" and (block.get("key") or "").lower() == "cleartextpassword":
                value = block.get("value", "")
                if not PCT_RE.match(value):
                    self.add("transport-and-secrets", file, find_line(text, r"(?i)cleartextpassword"), "error", "ClearTextPassword has a literal value (value not shown)")
        line = find_line(text, r"(?i)<packageSources")
        if sources and not clear:
            self.add("nuget-mapping", file, line, "warning", "packageSources has no <clear />, so sources from other nuget.config files may be inherited")
        mapping: List[Tuple[str, str]] = []
        has_mapping = False
        for block in root.iter():
            if block.tag.lower() == "packagesourcemapping":
                has_mapping = True
                for source in block:
                    for package in source:
                        mapping.append((source.get("key", ""), package.get("pattern", "")))
        if len(sources) >= 2 and not has_mapping:
            self.add("nuget-mapping", file, line, "error", "%d package sources and no <packageSourceMapping>: any source can supply any package ID" % len(sources))
            return
        if not has_mapping:
            return
        for prefix in self.prefixes:
            probe = (prefix + "Probe").lower()
            best: Tuple[int, int] = (-1, -1)
            winners: List[Tuple[str, str]] = []
            for key, pattern in mapping:
                pat = pattern.lower()
                rank: Optional[Tuple[int, int]] = None
                if pat.endswith("*"):
                    if probe.startswith(pat[:-1]):
                        rank = (1, len(pat) - 1)
                elif pat == probe:
                    rank = (2, len(pat))
                if rank is None or rank < best:
                    continue
                if rank > best:
                    best, winners = rank, []
                winners.append((key, pattern))
            public = [w for w in winners if w[0].lower() == "nuget.org" or "api.nuget.org" in sources.get(w[0], ("", False))[0]]
            mapping_line = find_line(text, r"(?i)<packageSourceMapping")
            if not winners or public:
                reason = "is not covered by any pattern" if not winners else "is won by public source %s through pattern %s" % (public[0][0], public[0][1])
                self.add("nuget-mapping", file, mapping_line, "error", "internal prefix %s %s" % (prefix, reason))
                self.sources.append(Source("nuget", "prefix " + prefix, "(none)" if not winners else public[0][0], file, mapping_line, "not covered by an internal source"))
            else:
                self.sources.append(Source("nuget", "prefix " + prefix, ", ".join(sorted({w[0] for w in winners})), file, mapping_line, "pattern " + ", ".join(sorted({w[1] for w in winners}))))


def decode(file: str, data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ScanError("%s is not UTF-8" % file)


def scan(files: Dict[str, bytes], scopes: List[str], prefixes: List[str]) -> Result:
    scanner = Scanner(scopes, prefixes)
    for name in sorted(files):
        base = name.rsplit("/", 1)[-1].lower()
        if base in ("pip.conf", "pip.ini"):
            scanner.pip_conf(name, decode(name, files[name]))
        elif base.startswith("requirements") and base.endswith(".txt"):
            scanner.requirements(name, decode(name, files[name]))
        elif base in ("pyproject.toml", "uv.toml"):
            scanner.uv(name, decode(name, files[name]), base == "pyproject.toml")
        elif base == ".npmrc":
            scanner.npmrc(name, decode(name, files[name]))
        elif base == ".yarnrc.yml":
            scanner.yarnrc(name, decode(name, files[name]))
        elif base == "nuget.config":
            scanner.nuget(name, decode(name, files[name]))
        elif base == "package.json":
            scanner.package_json(name, decode(name, files[name]))
    scanner.lookalikes()
    order = {c: i for i, c in enumerate(CHECKS)}
    findings = sorted(scanner.findings, key=lambda f: (order[f.check], f.file, f.line, f.message))
    return Result(findings, scanner.sources)
