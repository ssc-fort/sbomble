#!/usr/bin/env python3
"""
Refreshes the local critical-packages cache this plugin reads.

It fetches the latest release of https://github.com/ecosyste-ms/critical, downloads the SQLite database
published with it (the gzip-compressed asset, which is the smaller download), decompresses it, and writes
it to src/main/resources/critical-packages.db -- where the plugin picks it up from the classpath.

The database is large (~84MB uncompressed) and regenerable, so it is git-ignored: run this script before
building the plugin to populate (or update) the cache. The plugin works without it -- it simply sends
every query to the ecosyste.ms API -- so a build with no cache is fine, it just has no local hits.

Usage:
    python3 fetch-data.py

Only the Python standard library is used. Set GITHUB_TOKEN in the environment to avoid GitHub's
unauthenticated API rate limit (optional).
"""

import gzip
import json
import os
import shutil
import sys
import tempfile
import urllib.request

REPO = "ecosyste-ms/critical"
LATEST_RELEASE_API = f"https://api.github.com/repos/{REPO}/releases/latest"
# the compressed asset is the smaller download; it decompresses to the uncompressed one
ASSET_NAME = "critical-packages.db.gz"

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "src", "main", "resources", "critical-packages.db")

# a SQLite file starts with this 16-byte magic string -- checked after decompressing
SQLITE_MAGIC = b"SQLite format 3\x00"


def _request(url, accept="application/json"):
    headers = {"Accept": accept, "User-Agent": "sbomble-ecosystems-fetch-data"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.Request(url, headers=headers)


def latest_asset():
    """The download URL, name and size of the database asset of the latest release."""
    with urllib.request.urlopen(_request(LATEST_RELEASE_API)) as response:
        release = json.load(response)
    tag = release.get("tag_name", "?")
    for asset in release.get("assets", []):
        if asset.get("name") == ASSET_NAME:
            return tag, asset["browser_download_url"], asset.get("size")
    names = ", ".join(a.get("name", "?") for a in release.get("assets", []))
    raise SystemExit(f"release {tag} has no asset named {ASSET_NAME}; it has: {names}")


def download_and_decompress(url, destination):
    """Downloads the gzip asset to a temp file, decompresses it to destination, and checks the magic."""
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    fd, gz_path = tempfile.mkstemp(suffix=".db.gz")
    os.close(fd)
    try:
        print(f"downloading {url}")
        with urllib.request.urlopen(_request(url, accept="application/octet-stream")) as response, \
                open(gz_path, "wb") as out:
            shutil.copyfileobj(response, out)
        print(f"downloaded {os.path.getsize(gz_path):,} bytes, decompressing")
        # write to a temp file beside the target first, then move into place, so a failed run never
        # leaves a half-written database where the plugin would try to open it
        tmp_db = destination + ".tmp"
        with gzip.open(gz_path, "rb") as src, open(tmp_db, "wb") as dst:
            header = src.read(len(SQLITE_MAGIC))
            if header != SQLITE_MAGIC:
                os.remove(tmp_db)
                raise SystemExit("the decompressed file is not a SQLite database (bad magic header)")
            dst.write(header)
            shutil.copyfileobj(src, dst)
        os.replace(tmp_db, destination)
    finally:
        if os.path.exists(gz_path):
            os.remove(gz_path)


def main():
    try:
        tag, url, size = latest_asset()
    except urllib.error.HTTPError as error:
        hint = " (set GITHUB_TOKEN to raise the rate limit)" if error.code == 403 else ""
        raise SystemExit(f"could not read the latest release of {REPO}: HTTP {error.code}{hint}")
    print(f"latest release: {tag} ({ASSET_NAME}, {size:,} bytes compressed)" if size
          else f"latest release: {tag}")
    download_and_decompress(url, TARGET)
    print(f"wrote {os.path.getsize(TARGET):,} bytes to {TARGET}")
    print("done -- rebuild the plugin (mvn -pl plugins/ecosystems -am package, at the root of sbomble) to bundle the refreshed cache")


if __name__ == "__main__":
    main()
