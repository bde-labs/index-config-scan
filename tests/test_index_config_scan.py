import io
import json
import os
import sys
import unittest
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True

from index_config_scan import cli, tomlite  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
SYNTHETIC_VALUE = "EXAMPLE-NOT-A-" + "TOKEN"
SCOPE = ["--internal-scope", "@acme-internal"]
PREFIX = ["--internal-prefix", "Acme."]


def sample(name: str) -> str:
    return os.path.join(SAMPLES, name)


def run(args: List[str], files: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Run the CLI in-process. With `files` (a dict of text), nothing is read from disk."""
    out, err = io.StringIO(), io.StringIO()
    if files is None:
        code = cli.main(args, out, err)
    else:
        blobs = {name: text.encode("utf-8") for name, text in files.items()}
        code = cli.main(["--root", "mem"] + args, out, err, loader=lambda root: blobs)
    return code, out.getvalue(), err.getvalue()


def lines(out: str) -> List[str]:
    return out.splitlines()


def finding_lines(out: str) -> List[str]:
    return [l for l in lines(out) if not l.startswith(("source ", "summary "))]


NUGET_HEAD = '<configuration><packageSources><clear />'
NUGET_SOURCES = '<add key="nuget.org" value="https://api.nuget.org/v3/index.json" /><add key="internal" value="https://pkgs.example.com/nuget/v3/index.json" /></packageSources>'


def nuget(mapping: str, head: str = NUGET_HEAD) -> Dict[str, str]:
    return {"nuget.config": head + NUGET_SOURCES + mapping + "</configuration>"}


def mapping(*pairs: Tuple[str, str]) -> str:
    out = "<packageSourceMapping>"
    for key, pattern in pairs:
        out += '<packageSource key="%s"><package pattern="%s" /></packageSource>' % (key, pattern)
    return out + "</packageSourceMapping>"


class PipAndUv(unittest.TestCase):
    def test_clean_tree_exits_0(self) -> None:
        code, out, err = run(["--root", sample("clean")] + SCOPE + PREFIX)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(lines(out)[-1], "summary pip-uv-order=0 npm-scopes=0 nuget-mapping=0 transport-and-secrets=0")
        self.assertEqual(finding_lines(out), [l for l in lines(out) if l.startswith("source ")][:0])

    def test_pip_conf_extra_index_url_fails(self) -> None:
        code, out, _ = run([], {"pip.conf": "[global]\nindex-url = https://a.example.com/simple/\nextra_index_url = https://b.example.org/simple/\n"})
        self.assertEqual(code, 1)
        self.assertTrue(lines(out)[0].startswith("pip-uv-order pip.conf:3: error: extra-index-url adds a second index"))
        self.assertIn("pip's docs call this unsafe for private packages (dependency confusion)", lines(out)[0])

    def test_requirements_extra_index_url_fails(self) -> None:
        code, out, _ = run([], {"requirements-dev.txt": "# c\n--extra-index-url https://b.example.org/simple/ # note\nrequests\n"})
        self.assertEqual(code, 1)
        self.assertTrue(lines(out)[0].startswith("pip-uv-order requirements-dev.txt:2: error: --extra-index-url adds a second index"))

    def test_uv_unsafe_best_match_fails(self) -> None:
        code, out, _ = run([], {"pyproject.toml": '[tool.uv]\nindex-strategy = "unsafe-best-match"\n'})
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], 'pip-uv-order pyproject.toml:2: error: index-strategy = "unsafe-best-match" lets uv take a higher version from any index, which re-opens dependency confusion')

    def test_uv_unsafe_first_match_in_uv_toml_fails(self) -> None:
        code, out, _ = run([], {"uv.toml": 'index-strategy = "unsafe-first-match"\n'})
        self.assertEqual(code, 1)
        self.assertTrue(lines(out)[0].startswith('pip-uv-order uv.toml:1: error: index-strategy = "unsafe-first-match"'))

    def test_uv_default_strategy_with_two_indexes_passes_with_table_order(self) -> None:
        code, out, _ = run(["--root", sample("uv-order")])
        self.assertEqual(code, 0)
        self.assertEqual([l for l in lines(out) if l.startswith("source")], [
            "source uv 1 internal: https://pkgs.example.com/simple/ (pyproject.toml:13)",
            "source uv 2 gpu: https://gpu.example.org/simple/ (pyproject.toml:17) - explicit: used only through [tool.uv.sources]",
            "source uv 3 extra-index-url: https://extra.example.org/simple/ (pyproject.toml:6)",
            "source uv 4 mirror: https://mirror.example.com/simple/ (pyproject.toml:8) - default = true, lowest priority",
        ])



class NpmAndYarn(unittest.TestCase):
    def test_unmapped_internal_npm_scope_fails(self) -> None:
        code, out, _ = run(SCOPE, {".npmrc": "//pkgs.example.com/npm/:_authToken=${NPM_TOKEN}\n"})
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "npm-scopes .npmrc:1: error: internal scope @acme-internal has no registry mapping, so its packages resolve through registry (registry.npmjs.org (default))")

    def test_mapped_internal_npm_scope_passes(self) -> None:
        code, out, _ = run(SCOPE, {".npmrc": "@Acme-Internal:registry=https://pkgs.example.com/npm/\n"})
        self.assertEqual(code, 0)
        self.assertIn("source npm @Acme-Internal: https://pkgs.example.com/npm/ (.npmrc:1) - scope registry", lines(out))

    def test_yarn_npm_scopes_mapping_passes(self) -> None:
        code, out, _ = run(["--root", sample("yarn-mapped")] + SCOPE)
        self.assertEqual(code, 0)
        self.assertIn("source yarn @acme-internal: https://pkgs.example.com/npm/ (.yarnrc.yml:4) - scope registry", lines(out))

    def test_yarn_missing_scope_fails(self) -> None:
        code, out, _ = run(SCOPE, {".yarnrc.yml": 'npmRegistryServer: "https://registry.example.org"\nnpmScopes:\n  other:\n    npmRegistryServer: "https://o.example.com"\n'})
        self.assertEqual(code, 1)
        self.assertTrue(lines(out)[0].startswith("npm-scopes .yarnrc.yml:1: error: internal scope @acme-internal has no registry mapping"))

    def test_lookalike_scope_hosts_get_a_note(self) -> None:
        text = "@acme-internal:registry=https://pkgs.example.com/npm/\n@acme-internai:registry=https://pkgs.example.com.example.net/npm/\n"
        code, out, _ = run(SCOPE, {".npmrc": text})
        self.assertEqual(code, 0)
        self.assertEqual(lines(out)[0], "npm-scopes .npmrc:2: note: @acme-internai maps to pkgs.example.com.example.net and @acme-internal maps to pkgs.example.com; the hosts differ only by a suffix (a look-alike aid, not a verdict)")

    def test_tarball_url_dependency_warns(self) -> None:
        pkg = '{\n  "dependencies": {\n    "left-pad-example": "https://files.example.org/x-1.0.0.tgz?sig=1",\n    "ok": "^1.2.3"\n  }\n}\n'
        code, out, _ = run([], {"package.json": pkg})
        self.assertEqual(code, 0)
        self.assertEqual(lines(out)[0], "npm-scopes package.json:3: warning: left-pad-example depends on a tarball URL, which skips registry resolution (shape seen in GHSA-q32v-qm2p-gw4w)")
        self.assertEqual(len(finding_lines(out)), 1)


class NuGet(unittest.TestCase):
    def test_two_sources_without_mapping_fails(self) -> None:
        code, out, _ = run(PREFIX, nuget(""))
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "nuget-mapping nuget.config:1: error: 2 package sources and no <packageSourceMapping>: any source can supply any package ID")

    def test_mapping_that_misses_a_prefix_fails(self) -> None:
        code, out, _ = run(PREFIX, nuget(mapping(("nuget.org", "*"), ("internal", "Acme.Core.*"))))
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "nuget-mapping nuget.config:1: error: internal prefix Acme. is won by public source nuget.org through pattern *")

    def test_prefix_without_any_matching_pattern_fails(self) -> None:
        code, out, _ = run(PREFIX, nuget(mapping(("nuget.org", "Newtonsoft.*"), ("internal", "Other.*"))))
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "nuget-mapping nuget.config:1: error: internal prefix Acme. is not covered by any pattern")

    def test_mapping_that_covers_the_prefix_passes_and_shows_the_winner(self) -> None:
        code, out, _ = run(PREFIX, nuget(mapping(("nuget.org", "*"), ("internal", "Acme.*"))))
        self.assertEqual(code, 0)
        self.assertIn("source nuget prefix Acme.: internal (nuget.config:1) - pattern Acme.*", lines(out))

    def test_longest_prefix_beats_star_and_exact_beats_prefix(self) -> None:
        code, _, _ = run(["--internal-prefix", "Acme.Core."], nuget(mapping(("nuget.org", "Acme.*"), ("internal", "Acme.Core.*"))))
        self.assertEqual(code, 0)
        code, _, _ = run(["--internal-prefix", "Acme.Core."], nuget(mapping(("internal", "Acme.*"), ("nuget.org", "Acme.Core.Probe"))))
        self.assertEqual(code, 1)



class TransportAndSecrets(unittest.TestCase):
    def test_http_registry_fails(self) -> None:
        code, out, _ = run([], {".npmrc": "registry=http://pkgs.example.com/npm/\n"})
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "transport-and-secrets .npmrc:1: error: registry is a plain-HTTP URL (http://pkgs.example.com/npm/)")

    def test_http_pip_index_fails(self) -> None:
        code, out, _ = run([], {"pip.conf": "[global]\nindex-url = http://a.example.com/simple/\n"})
        self.assertEqual(code, 1)
        self.assertTrue(lines(out)[0].startswith("transport-and-secrets pip.conf:2: error: index-url is a plain-HTTP URL"))

    def test_http_allowed_by_yarn_whitelist_warns(self) -> None:
        text = 'unsafeHttpWhitelist:\n  - "*.example.com"\nnpmRegistryServer: "http://pkgs.example.com"\n'
        code, out, _ = run([], {".yarnrc.yml": text})
        self.assertEqual(code, 0)
        self.assertEqual(lines(out)[0], "transport-and-secrets .yarnrc.yml:3: warning: npmRegistryServer is a plain-HTTP URL, allowed by unsafeHttpWhitelist")

    def test_literal_bare_auth_token_fails_and_value_is_absent_from_all_output(self) -> None:
        files = {".npmrc": "registry=https://pkgs.example.com/npm/\n_authToken=%s\n" % SYNTHETIC_VALUE}
        code, out, err = run([], files)
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "transport-and-secrets .npmrc:2: error: bare _authToken has a literal value (value not shown); npm's docs call a bare auth key bad config")
        code, json_out, json_err = run(["--json"], files)
        for text in (out, err, json_out, json_err):
            self.assertNotIn(SYNTHETIC_VALUE, text)

    def test_env_var_auth_token_passes(self) -> None:
        code, out, _ = run([], {".npmrc": "//pkgs.example.com/npm/:_authToken=${NPM_TOKEN}\n_authToken=${NPM_TOKEN}\n"})
        self.assertEqual(code, 0)

    def test_scoped_literal_auth_token_fails(self) -> None:
        code, out, _ = run([], {".npmrc": "//pkgs.example.com/npm/:_authToken=%s\n" % SYNTHETIC_VALUE})
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "transport-and-secrets .npmrc:1: error: _authToken has a literal value (value not shown)")
        self.assertNotIn(SYNTHETIC_VALUE, out)

    def test_yarn_literal_auth_token_fails(self) -> None:
        text = "npmScopes:\n  acme-internal:\n    npmRegistryServer: https://pkgs.example.com/npm/\n    npmAuthToken: %s\n" % SYNTHETIC_VALUE
        code, out, _ = run([], {".yarnrc.yml": text})
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "transport-and-secrets .yarnrc.yml:4: error: npmAuthToken has a literal value (value not shown)")
        self.assertNotIn(SYNTHETIC_VALUE, out)

    def test_nuget_cleartext_password_literal_fails_and_env_passes(self) -> None:
        def cfg(value: str) -> Dict[str, str]:
            return {"nuget.config": '<configuration><packageSourceCredentials><internal><add key="ClearTextPassword" value="%s" /></internal></packageSourceCredentials></configuration>' % value}
        code, out, _ = run([], cfg(SYNTHETIC_VALUE))
        self.assertEqual(code, 1)
        self.assertEqual(lines(out)[0], "transport-and-secrets nuget.config:1: error: ClearTextPassword has a literal value (value not shown)")
        self.assertNotIn(SYNTHETIC_VALUE, out)
        self.assertEqual(run([], cfg("%NUGET_PASSWORD%"))[0], 0)

    def test_url_password_in_index_fails_and_is_redacted(self) -> None:
        code, out, _ = run(["--json"], {"requirements.txt": "-i https://user:%s@localhost/simple/\n" % SYNTHETIC_VALUE})
        self.assertEqual(code, 1)
        self.assertNotIn(SYNTHETIC_VALUE, out)
        data = json.loads(out)
        self.assertEqual(data["findings"][0]["message"], "--index-url has a literal user:password in its URL (value not shown)")
        self.assertEqual(data["sources"][0]["target"], "https://<userinfo removed>@localhost/simple/")

    def test_url_query_and_fragment_are_redacted_in_every_output(self) -> None:
        files = {
            "pip.conf": "[global]\nindex-url = https://pkgs.example.com/simple/?token=%s\nextra-index-url = https://extra.example.org/simple/#token=%s\n" % (SYNTHETIC_VALUE, SYNTHETIC_VALUE),
            ".npmrc": "registry=http://pkgs.example.com/npm/?token=%s\n" % SYNTHETIC_VALUE,
            "nuget.config": '<configuration><packageSources><add key="internal" value="https://pkgs.example.com/v3/index.json?token=%s#%s" /></packageSources></configuration>' % (SYNTHETIC_VALUE, SYNTHETIC_VALUE),
        }
        code, out, _ = run([], files)
        self.assertEqual(code, 1)
        self.assertNotIn(SYNTHETIC_VALUE, out)
        self.assertNotIn(SYNTHETIC_VALUE, run(["--json"], files)[1])
        self.assertIn("source pip index-url: https://pkgs.example.com/simple/?<query removed> (pip.conf:2) - base index", lines(out))
        self.assertIn("source nuget internal: https://pkgs.example.com/v3/index.json?<query removed>#<fragment removed> (nuget.config:1)", lines(out))
        self.assertIn("transport-and-secrets .npmrc:1: error: registry is a plain-HTTP URL (http://pkgs.example.com/npm/?<query removed>)", lines(out))

class TomlReader(unittest.TestCase):
    def test_tomlite_reads_tables_arrays_inline_tables_and_multiline_strings(self) -> None:
        text = 'a = 1\nb = "x\\"y"\n[t]\nc = [1, 2,\n  3]\nd = { e = 1, f = "z" }\ns = """\nline\n"""\n[[arr]]\nn = 1\n[[arr]]\nn = 2\n[t.sub]\nz = true\n'
        self.assertEqual(tomlite.loads(text), {
            "a": 1, "b": 'x"y', "t": {"c": [1, 2, 3], "d": {"e": 1, "f": "z"}, "s": "line\n", "sub": {"z": True}},
            "arr": [{"n": 1}, {"n": 2}],
        })

    def test_tomlite_rejects_broken_input(self) -> None:
        for text in ("[project\nname = 1\n", "a = 1 2\n", "a =\n", 'a = "x\n', "[a]\n[a]\n", "a = 1\na = 2\n", "a = [1, 2\n", "a = {b = 1\n"):
            with self.assertRaises(tomlite.TomlError, msg=text):
                tomlite.loads(text)

    def test_deeply_nested_array_is_reported_as_invalid_toml(self) -> None:
        code, out, err = run([], {"uv.toml": "a = " + "[" * 5000 + "\n"})
        self.assertEqual((code, out, err), (2, "", "error: uv.toml is not valid TOML\n"))


class InputAndOutput(unittest.TestCase):
    def test_risky_tree_exits_1_with_every_check_counted(self) -> None:
        code, out, err = run(["--root", sample("risky")] + SCOPE + PREFIX)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(lines(out)[-1], "summary pip-uv-order=3 npm-scopes=2 nuget-mapping=2 transport-and-secrets=3")
        self.assertNotIn(SYNTHETIC_VALUE, out)

    def test_malformed_toml_exits_2(self) -> None:
        self.assertEqual(run(["--root", sample("bad-toml")]), (2, "", "error: pyproject.toml is not valid TOML\n"))

    def test_malformed_nuget_xml_exits_2(self) -> None:
        self.assertEqual(run([], {"nuget.config": "<configuration>"}), (2, "", "error: nuget.config is not valid XML\n"))

    def test_non_utf8_file_exits_2(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["--root", "mem"], out, err, loader=lambda root: {".npmrc": b"\xff\xfe"})
        self.assertEqual((code, out.getvalue(), err.getvalue()), (2, "", "error: .npmrc is not UTF-8\n"))

    def test_bad_arguments_exit_2(self) -> None:
        usage = "error: expected --root DIR [--internal-scope @SCOPE ...] [--internal-prefix PREFIX ...] [--json]\n"
        for args in ([], ["--root"], ["--root", "a", "--root", "b"], ["--root", "a", "--internal-scope", "acme"], ["--root", "a", "--bogus"]):
            self.assertEqual(run(args), (2, "", usage), args)

    def test_root_that_is_not_a_directory_exits_2(self) -> None:
        self.assertEqual(run(["--root", sample("does-not-exist")]), (2, "", "error: --root is not a directory\n"))

    def test_json_output_has_findings_sources_and_summary(self) -> None:
        code, out, _ = run(["--root", sample("risky"), "--json"] + SCOPE + PREFIX)
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(sorted(data), ["findings", "sources", "summary"])
        self.assertEqual(data["summary"], {"pip-uv-order": 3, "npm-scopes": 2, "nuget-mapping": 2, "transport-and-secrets": 3})
        self.assertEqual(sorted(data["findings"][0]), ["check", "file", "line", "message", "severity"])

    def test_discovery_reads_only_known_config_names_under_root(self) -> None:
        files = cli.load_tree(SAMPLES)
        self.assertEqual(sorted(files), [
            "bad-toml/pyproject.toml", "clean/.npmrc", "clean/nuget.config", "clean/pip.conf", "clean/pyproject.toml",
            "risky/.npmrc", "risky/nuget.config", "risky/package.json", "risky/pip.conf", "risky/pyproject.toml", "risky/requirements.txt",
            "uv-order/pyproject.toml", "yarn-mapped/.yarnrc.yml",
        ])

    def test_oversize_file_is_refused(self) -> None:
        original = cli.MAX_FILE
        cli.MAX_FILE = 10
        try:
            code, out, err = run(["--root", sample("clean")])
        finally:
            cli.MAX_FILE = original
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: ") and err.endswith(" is larger than 10 bytes\n"))


if __name__ == "__main__":
    unittest.main()
