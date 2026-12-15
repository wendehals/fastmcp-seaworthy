<!--
Added in the fork github.com/wendehals/fastmcp-seaworthy; not part of the
upstream project. Licensed under Apache-2.0 like the rest of the repository.
-->

# Releases of this fork

This repository is a fork of
[stephaneberle9/fastmcp-seaworthy](https://github.com/stephaneberle9/fastmcp-seaworthy).
Every change here is offered upstream as a pull request. Until an upstream
release contains a change, consumers that need it install a release of the
fork. The fork cannot publish to PyPI under the upstream name, so it releases
through GitHub instead:

- every release carries a [PEP 440 local version
  label](https://packaging.python.org/en/latest/specifications/version-specifiers/#local-version-identifiers),
  e.g. `0.3.0+fork.1`, so it can never be mistaken for an upstream release;
- its wheel and sdist are attached to a GitHub Release;
- a static [PEP 503](https://peps.python.org/pep-0503/) simple index on the
  fork's GitHub Pages lists them: `https://wendehals.github.io/fastmcp-seaworthy/simple/`.

## Modified files

The fork keeps the Apache-2.0 licence. Files it adds or changes for its
release path carry a notice at the top that says so (Apache-2.0, section 4(b)):

| File | Change |
| ---- | ------ |
| `pyproject.toml` | modified: `tagged-metadata = true` keeps a tag's local version label |
| `.github/workflows/publish.yml` | modified: runs only in the upstream repository |
| `.github/workflows/publish-test.yml` | modified: runs only in the upstream repository |
| `.github/workflows/fork-release.yml` | added: builds a tagged release and attaches it to a GitHub Release |
| `.github/workflows/fork-index.yml` | added: regenerates the simple index on GitHub Pages |
| `.github/scripts/build_simple_index.py` | added: writes the simple index from the releases |
| `FORK.md` | added: this file |

## Releasing

1. Merge the change to `main`; the release workflow refuses a tag whose commit
   is not on `main`.
2. Tag the commit with the upstream version it builds on and a local label,
   lower case, and push the tag:

   ```bash
   git tag v0.3.0+fork.1
   git push origin v0.3.0+fork.1
   ```

   The version comes from the tag through `uv-dynamic-versioning`: the tag
   `v0.3.0+fork.1` builds `0.3.0+fork.1`. Count the last part up for the next
   fork release on the same upstream version (`+fork.2`).
3. `fork-release.yml` checks the tag, builds the wheel and sdist, checks that
   their version is the tag's, installs the wheel in a fresh environment,
   creates the GitHub Release with both files and starts `fork-index.yml`,
   which deploys the regenerated index to GitHub Pages.

A released file never changes: consumers' lockfiles record its hash. The
workflow refuses a tag that has a release already; tag a new label instead.

`publish.yml` and `publish-test.yml` (PyPI and TestPyPI) do not run in the
fork, not even for a GitHub Release created by hand.

After deleting or editing a release by hand, regenerate the index: run
"Fork package index" in the Actions tab, or `gh workflow run fork-index.yml
--ref main`.

### One-time setup

GitHub Pages must be enabled with "GitHub Actions" as its source (Settings →
Pages → Build and deployment → Source), or:

```bash
gh api -X POST repos/wendehals/fastmcp-seaworthy/pages -f build_type=workflow
```

## Installing a fork release

The index holds only this package; its dependencies come from PyPI. Pin the
exact version, local label included.

uv, with the fork's index ahead of PyPI (uv takes a package from the first
index that has it, so `fastmcp-seaworthy` comes only from the fork's index):

```bash
uv pip install --index https://wendehals.github.io/fastmcp-seaworthy/simple \
  'fastmcp-seaworthy==0.3.0+fork.1'
```

In a project, in `pyproject.toml`:

```toml
[project]
dependencies = ["fastmcp-seaworthy==0.3.0+fork.1"]

[[tool.uv.index]]
name = "fastmcp-seaworthy-fork"
url = "https://wendehals.github.io/fastmcp-seaworthy/simple"
explicit = true

[tool.uv.sources]
fastmcp-seaworthy = { index = "fastmcp-seaworthy-fork" }
```

pip:

```bash
pip install --extra-index-url https://wendehals.github.io/fastmcp-seaworthy/simple \
  'fastmcp-seaworthy==0.3.0+fork.1'
```

No index other than this one can serve a version with the fork's local label:
PyPI refuses uploads with local version labels.
