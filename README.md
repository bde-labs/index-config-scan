# index-config-scan

Scan package index configurations for unsafe registry settings.

[![Checks](https://github.com/bde-labs/index-config-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/index-config-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Run against a local directory:

```sh
uvx --from git+https://github.com/bde-labs/index-config-scan index-config-scan --root DIR
pipx install git+https://github.com/bde-labs/index-config-scan
index-config-scan --root DIR
```

From a source checkout, run the included sample:

```sh
python3 -B -m index_config_scan --root samples/clean
```

Example output ends with:

```text
summary pip-uv-order=0 npm-scopes=0 nuget-mapping=0 transport-and-secrets=0
```

An offline reading aid for the package-index settings in a **made-up** project: `pip.conf`, `pip.ini`, `requirements*.txt` (index option lines only), `pyproject.toml`, `uv.toml`, `.npmrc`, `.yarnrc.yml`, `nuget.config` and `package.json`. It shows which registry is asked first, and flags setups that let a stranger's public package replace a private one ("dependency confusion"), plain-HTTP registries, and passwords or tokens typed straight into a file. It only reads files, never contacts a registry, and never prints a secret value (findings name the key, file and line).

It is a config reading aid. It cannot see registry contents, lockfiles, or settings that live outside the files (for example `PIP_EXTRA_INDEX_URL` or `UV_INDEX_STRATEGY`), and a registry-side proxy can change the real order. It reads only files under `--root`, never `~/.npmrc` or `/etc/pip.conf`.

## Run

```
python3 -B -m index_config_scan --root DIR [--internal-scope @acme-internal ...] [--internal-prefix Acme. ...] [--json]
bash check
```

Python 3.9 or newer, standard library only (the TOML files are read by a small built-in reader, `tomlite.py`, because `tomllib` exists only from Python 3.11). Use `python3 -B` so no `__pycache__` folder appears. Output is one line per finding, `<check-id> <file>:<line>: <severity>: <message>`, then `source` lines (the registry table, per ecosystem), then a `summary` line. Exit 1 if any finding is an `error`, 0 otherwise, 2 for unusable input.

## Checks

| Check id | What it reports |
|---|---|
| `pip-uv-order` | `extra-index-url` (pip.conf, pip.ini) or `--extra-index-url` (requirements) is an error: pip merges all indexes and takes the best version, and its docs call this unsafe for private packages. uv `index-strategy` of `unsafe-best-match` or `unsafe-first-match` is an error. |
| `npm-scopes` | Each `--internal-scope` needs an `@scope:registry=` line (`.npmrc`) or an `npmScopes` entry (`.yarnrc.yml`), else error. Two scope hosts that differ only by a suffix get a note. A `package.json` dependency version that is an `http(s)://...tgz` URL is a warning. |
| `nuget-mapping` | Two or more sources and no `<packageSourceMapping>` is an error. Each `--internal-prefix` must be won by a non-public source (exact ID, then longest prefix pattern, then `*`), else error. No `<clear />` is a warning. |
| `transport-and-secrets` | A plain-HTTP registry or index URL is an error (a warning when Yarn's `unsafeHttpWhitelist` or NuGet `allowInsecureConnections="true"` allows it). A literal credential is an error: `_authToken`, `_auth` or `_password` in `.npmrc` (bare, or scoped without `${VAR}`), Yarn `npmAuthToken` or `npmAuthIdent`, NuGet `ClearTextPassword` without `%VAR%`, or `user:password@` in an index URL. |

## The source table

Lines such as `source uv 2 gpu: https://... (pyproject.toml:17)`. For uv the order follows the uv indexes documentation: `[[tool.uv.index]]` entries and `extra-index-url` values are consulted in the order defined, and the default index (`index-url`, or `default = true`) is always last. An `explicit = true` index is used only through `[tool.uv.sources]`. So uv consults `--extra-index-url` entries **before** the default index, the opposite of what many pip users assume. pip has no priority: it merges all indexes. For NuGet the table shows the winning source for each internal prefix.

## Limits

- TOML is read by the built-in subset reader (tables, arrays of tables, strings, numbers, booleans, arrays, inline tables; dates stay text); anything else is "not valid TOML" (exit 2). `.yarnrc.yml` is read with a line-based YAML subset (block mappings, `unsafeHttpWhitelist` list items, quotes, comments; flow style and anchors are ignored).
- Only project-level files are read, not the layers npm merges. Look-alike notes are a reading aid, not a verdict.
- Poetry, Bundler, Gradle, Maven, Cargo, Go, lockfiles and environment variables are out of scope (Gradle's GHSA-w78c-w6vf-rw82 is motivation only).
- Files over 1 MiB, more than 2,000 config files, symlinks, `node_modules` and `.git` are skipped or refused.
- All sample hosts, scopes and the secret `EXAMPLE-NOT-A-TOKEN` are invented. No code was copied from `confused` or any other scanner.

## Contributing

Report bugs in [issues](https://github.com/bde-labs/index-config-scan/issues) and discuss changes in [Discussions](https://github.com/bde-labs/index-config-scan/discussions). Run `bash check` before submitting changes.
