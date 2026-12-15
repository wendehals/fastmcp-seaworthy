# Added in the fork github.com/wendehals/fastmcp-seaworthy; not part of the
# upstream project. Licensed under Apache-2.0 like the rest of the repository.
# See FORK.md.
"""Build a static PEP 503 simple index from the fork's GitHub Releases.

The index lists every wheel and sdist attached to a published (non-draft)
release whose version carries a PEP 440 local version label (``+...``). Only
those are fork releases; a version without a label could collide with an
upstream release on PyPI. The links point at the release assets themselves,
each with its sha256 and the Requires-Python of the distribution, so pip and uv
verify the download and skip versions the interpreter does not support.

Standard library only, so the workflow runs it without installing anything::

    python .github/scripts/build_simple_index.py --repo OWNER/NAME --out _site

``GH_TOKEN`` (or ``GITHUB_TOKEN``) authenticates the API calls when set.
"""

from __future__ import annotations

import argparse
import email.parser
import hashlib
import html
import json
import os
import re
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

PROJECT = "fastmcp-seaworthy"
# A wheel or sdist file name of the project with a local version label, e.g.
# fastmcp_seaworthy-0.3.0+fork.1-py3-none-any.whl or
# fastmcp_seaworthy-0.3.0+fork.1.tar.gz.
_DIST_RE = re.compile(
    r"^fastmcp_seaworthy-(?P<version>[0-9][a-z0-9.]*\+[a-z0-9.]+)"
    r"(?:-[^/]+\.whl|\.tar\.gz)$"
)


@dataclass(frozen=True)
class Dist:
    filename: str
    version: str
    url: str
    sha256: str
    requires_python: str | None


def _request(url: str, token: str | None, accept: str) -> bytes:
    headers = {"Accept": accept, "User-Agent": "simple-index-builder"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _releases(api: str, repo: str, token: str | None) -> list[dict]:
    releases: list[dict] = []
    page = 1
    while True:
        url = f"{api}/repos/{repo}/releases?per_page=100&page={page}"
        batch = json.loads(_request(url, token, "application/vnd.github+json"))
        releases.extend(batch)
        if len(batch) < 100:
            return releases
        page += 1


def _requires_python(filename: str, data: bytes) -> str | None:
    """Read Requires-Python from a wheel's METADATA or an sdist's PKG-INFO."""
    if filename.endswith(".whl"):
        with zipfile.ZipFile(BytesIO(data)) as zf:
            name = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
            raw = zf.read(name)
    else:
        with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as tf:
            member = next(
                m
                for m in tf.getmembers()
                if m.name.count("/") == 1 and m.name.endswith("/PKG-INFO")
            )
            extracted = tf.extractfile(member)
            if extracted is None:
                return None
            raw = extracted.read()
    metadata = email.parser.BytesHeaderParser().parsebytes(raw)
    return metadata.get("Requires-Python")


def collect(api: str, repo: str, token: str | None) -> list[Dist]:
    dists: list[Dist] = []
    for release in _releases(api, repo, token):
        if release.get("draft"):
            continue
        for asset in release.get("assets", []):
            match = _DIST_RE.match(asset["name"])
            if not match:
                continue
            data = _request(
                asset["browser_download_url"], token, "application/octet-stream"
            )
            sha256 = hashlib.sha256(data).hexdigest()
            # GitHub records a digest for assets uploaded since mid-2025; a
            # mismatch means the download is not the uploaded file.
            digest = asset.get("digest")
            if digest and digest != f"sha256:{sha256}":
                sys.exit(
                    f"{asset['name']}: download has sha256 {sha256}, GitHub records {digest}"
                )
            dists.append(
                Dist(
                    filename=asset["name"],
                    version=match["version"],
                    url=asset["browser_download_url"],
                    sha256=sha256,
                    requires_python=_requires_python(asset["name"], data),
                )
            )
    dists.sort(key=lambda d: d.filename)
    return dists


def _page(title: str, body: list[str]) -> str:
    return "\n".join(
        [
            "<!DOCTYPE html>",
            "<html>",
            "  <head>",
            '    <meta name="pypi:repository-version" content="1.0">',
            f"    <title>{html.escape(title)}</title>",
            "  </head>",
            "  <body>",
            *(f"    {line}" for line in body),
            "  </body>",
            "</html>",
            "",
        ]
    )


def write_index(dists: list[Dist], out: Path, repo: str) -> None:
    simple = out / "simple"
    project_dir = simple / PROJECT
    project_dir.mkdir(parents=True, exist_ok=True)

    (simple / "index.html").write_text(
        _page("Simple index", [f'<a href="{PROJECT}/">{PROJECT}</a><br>']),
        encoding="utf-8",
    )

    links = []
    for d in dists:
        attrs = f'href="{html.escape(d.url)}#sha256={d.sha256}"'
        if d.requires_python:
            attrs += f' data-requires-python="{html.escape(d.requires_python)}"'
        links.append(f"<a {attrs}>{html.escape(d.filename)}</a><br>")
    (project_dir / "index.html").write_text(
        _page(f"Links for {PROJECT}", [f"<h1>Links for {PROJECT}</h1>", *links]),
        encoding="utf-8",
    )

    versions = sorted({d.version for d in dists})
    repo_link = (
        f'<a href="https://github.com/{html.escape(repo)}">{html.escape(repo)}</a>'
    )
    (out / "index.html").write_text(
        _page(
            f"{PROJECT} package index",
            [
                f"<h1>{PROJECT} package index</h1>",
                f"<p>Releases of the fork {repo_link}, each with a local version label.</p>",
                '<p>Simple index (PEP 503): <a href="simple/">simple/</a></p>',
                f"<p>Versions: {html.escape(', '.join(versions)) or 'none yet'}</p>",
            ],
        ),
        encoding="utf-8",
    )
    # GitHub Pages must serve the files as they are, without Jekyll.
    (out / ".nojekyll").write_text("", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="OWNER/NAME of the repository")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument(
        "--api", default="https://api.github.com", help="GitHub API base URL"
    )
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    dists = collect(args.api.rstrip("/"), args.repo, token)
    write_index(dists, args.out, args.repo)
    for d in dists:
        print(f"{d.filename}  sha256={d.sha256}  requires-python={d.requires_python}")
    print(f"{len(dists)} file(s) in {args.out / 'simple' / PROJECT / 'index.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
