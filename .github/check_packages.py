"""Inspect unpacked release artifacts before upload. Never log matched data."""

import json
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path

# Check both text and binary string tables, including UTF-16 paths in native builds.
LOCAL = re.compile(
    rb"(?i)(?:(?<!/build)/(?:users|home|private/tmp|tmp|var/folders|root|github/workspace)/"
    rb"|[a-z]:[\\/](?:users|actions-runner|a)[\\/]|file:///|/builds/)"
)
IDENTITY = re.compile(
    rb"(?im)^(?:author|author-email|maintainer|maintainer-email):[ \t]*\S"
)


def inspect(name, data, revision):
    if LOCAL.search(name.encode()) or LOCAL.search(data.replace(b"\0", b"")):
        raise ValueError("local build path")
    if name.endswith((".pdb", ".dSYM", ".env", ".npmrc", ".gitconfig", ".git/config")):
        raise ValueError("unexpected local file")
    if name.endswith(("/METADATA", "/PKG-INFO")) and IDENTITY.search(
        data.split(b"\n\n", 1)[0]
    ):
        raise ValueError("Python author metadata")
    if name.endswith("/package.json"):
        manifest = json.loads(data)
        if any(
            manifest.get(key)
            for key in ("author", "contributors", "maintainers", "_npmUser")
        ):
            raise ValueError("npm author metadata")
        if manifest.get("gitHead", revision) != revision:
            raise ValueError("unexpected npm source revision")
    if name.endswith("/.cargo_vcs_info.json"):
        git = json.loads(data)
        if not revision or git.get("path_in_vcs") or git["git"] != {"sha1": revision}:
            raise ValueError("expected a clean public checkout at the release revision")
    if name.endswith(("/Cargo.toml", "/Cargo.toml.orig", "/pyproject.toml")):
        if re.search(rb"(?m)^\s*(?:authors|maintainers)\s*=\s*\[\s*[^\s\]]", data):
            raise ValueError("source author metadata")


def check(path, revision):
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as wheel:
            for item in wheel.infolist():
                inspect(item.filename, wheel.read(item), revision)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for entry in archive:
                if entry.uid or entry.gid or entry.uname or entry.gname:
                    raise ValueError("tar owner metadata")
                if not (entry.isfile() or entry.isdir()):
                    raise ValueError("unexpected archive entry")
                if entry.isfile():
                    stream = archive.extractfile(entry)
                    if stream is None:
                        raise ValueError("unreadable archive member")
                    inspect(entry.name, stream.read(), revision)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit("Expected a release artifact")
    for filename in sys.argv[1:]:
        check(Path(filename), os.environ.get("GITHUB_SHA"))
        print("Package metadata check passed")
