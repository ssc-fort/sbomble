#!/usr/bin/env python3
"""
Builds (or refreshes) the local copy of the GitHub Advisory Database (GHSA) this plugin reads.

It clones -- or, if it is already there, updates -- the GitHub advisory database into a local folder
`.ghsa`, then populates this plugin's resources from it:

  * src/main/resources/ghsa/            -- the github-reviewed advisories, copied FLAT (one
                                           GHSA-....json per advisory, with the year/month folder
                                           structure of the database removed), read from the classpath
                                           by the plugin.
  * src/main/resources/cve2ghsa.tsv     -- a tab-separated CVE->GHSA index: each line is a CVE id and
                                           then the GHSA ids that alias it, built from the advisories'
                                           `aliases`. The plugin uses it to answer a CVE query.
  * src/main/resources/ghsa.properties  -- the build record: sbomble.source.url (the database URL),
                                           sbomble.source.version (the git commit the copy was built
                                           from) and sbomble.source.published (that commit's timestamp).
                                           The plugin prefixes these to every answer.

All three resources, and the `.ghsa` clone, are large and regenerable, so they are git-ignored: run this
script before building the plugin to populate (or update) them. The plugin refuses to start if they are
missing (io.sbomble.plugin.ghsa.GHSAVulnerabilityDataProvider#init), so a build without them is caught.

This is the GHSA counterpart of fetch-data.py in the ecosystems plugin (plugins/ecosystems). It clones
rather than downloads a published asset, because GHSA publishes the database as a git repository.

Usage:
    python3 build-or-refresh-ghsa.py            # clone or pull .ghsa, then rebuild the resources
    python3 build-or-refresh-ghsa.py --offline  # skip the clone/pull, rebuild from the existing .ghsa

Only the Python standard library is used. `git` must be on the PATH. The clone is shallow and limited
(blobless partial clone, sparse-checkout of only the github-reviewed advisories) to keep it small.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

# the advisory database, cloned as a git repository
REPO_GIT_URL = "https://github.com/github/advisory-database.git"
# the URL recorded in the build record and reported by the plugin (the human-facing repository)
REPO_WEB_URL = "https://github.com/github/advisory-database"
# only the curated, github-reviewed advisories are copied; the sparse-checkout is limited to this path
REVIEWED_SUBPATH = os.path.join("advisories", "github-reviewed")

HERE = os.path.dirname(os.path.abspath(__file__))
GHSA_CLONE = os.path.join(HERE, ".ghsa")
RESOURCES = os.path.join(HERE, "src", "main", "resources")
GHSA_DEST = os.path.join(RESOURCES, "ghsa")
INDEX_FILE = os.path.join(RESOURCES, "cve2ghsa.tsv")
PROPERTIES_FILE = os.path.join(RESOURCES, "ghsa.properties")

CVE_PREFIX = "CVE-"


def _git(args, cwd=None, capture=False):
    """Runs a git command, raising a clear error if git is missing or the command fails."""
    try:
        result = subprocess.run(["git", *args], cwd=cwd, check=True,
                                stdout=subprocess.PIPE if capture else None,
                                stderr=None if capture else None,
                                text=True)
    except FileNotFoundError:
        raise SystemExit("git is required but was not found on the PATH")
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"git {' '.join(args)} failed with exit code {error.returncode}")
    return result.stdout.strip() if capture else None


def clone_or_pull():
    """
    Clones the advisory database into .ghsa, or updates it if it is already there. A blobless partial
    clone with a sparse-checkout of only the github-reviewed advisories keeps the download small.
    """
    if os.path.isdir(os.path.join(GHSA_CLONE, ".git")):
        print(f"updating the existing clone in {GHSA_CLONE}")
        _git(["fetch", "--depth", "1", "origin", "HEAD"], cwd=GHSA_CLONE)
        _git(["reset", "--hard", "FETCH_HEAD"], cwd=GHSA_CLONE)
    else:
        print(f"cloning {REPO_GIT_URL} into {GHSA_CLONE} (shallow, github-reviewed only)")
        _git(["clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO_GIT_URL, GHSA_CLONE])
        _git(["sparse-checkout", "set", REVIEWED_SUBPATH], cwd=GHSA_CLONE)


def source_info():
    """The build record of the clone: the database URL, the HEAD commit, and that commit's timestamp."""
    commit = _git(["rev-parse", "HEAD"], cwd=GHSA_CLONE, capture=True)
    published = _git(["show", "-s", "--format=%cI", "HEAD"], cwd=GHSA_CLONE, capture=True)
    return {
        "sbomble.source.url": REPO_WEB_URL,
        "sbomble.source.version": commit,
        "sbomble.source.published": published,
    }


def copy_flat(reviewed_root, dest):
    """
    Copies every GHSA-....json advisory under reviewed_root into dest, flat (the year/month folders are
    dropped). dest is emptied first, so advisories withdrawn upstream do not linger. Returns the count.
    """
    if not os.path.isdir(reviewed_root):
        raise SystemExit(f"the github-reviewed advisories are not in the clone (looked in {reviewed_root}); "
                         f"the clone may be incomplete -- try again without --offline")
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)

    count = 0
    for root, _dirs, files in os.walk(reviewed_root):
        for filename in files:
            if filename.startswith("GHSA-") and filename.endswith(".json"):
                target = os.path.join(dest, filename)
                if os.path.exists(target):
                    print(f"warning: two advisories named {filename}; keeping the first", file=sys.stderr)
                    continue
                shutil.copyfile(os.path.join(root, filename), target)
                count += 1
    return count


def build_index(advisories_dir):
    """
    Builds the CVE->GHSA index from the flat advisory copy: for each advisory, every alias that is a CVE id
    maps that CVE to the advisory's own GHSA id. Returns {CVE: [GHSA ids]}, each list sorted and unique.
    """
    mapping = {}
    for filename in os.listdir(advisories_dir):
        if not (filename.startswith("GHSA-") and filename.endswith(".json")):
            continue
        path = os.path.join(advisories_dir, filename)
        try:
            with open(path, encoding="utf-8") as handle:
                advisory = json.load(handle)
        except (OSError, json.JSONDecodeError) as error:
            print(f"warning: skipping {filename}, could not read it: {error}", file=sys.stderr)
            continue
        ghsa_id = advisory.get("id")
        if not ghsa_id:
            print(f"warning: {filename} has no id, skipping it in the index", file=sys.stderr)
            continue
        for alias in advisory.get("aliases", []) or []:
            if isinstance(alias, str) and alias.upper().startswith(CVE_PREFIX):
                mapping.setdefault(alias.upper(), set()).add(ghsa_id)
    return {cve: sorted(ghsa_ids) for cve, ghsa_ids in mapping.items()}


def write_index(mapping, path):
    """Writes the CVE->GHSA index as a tab-separated file, sorted by CVE for a stable, diff-able result."""
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for cve in sorted(mapping):
            handle.write(cve + "\t" + "\t".join(mapping[cve]) + "\n")


def write_properties(info, advisory_count, cve_count, path):
    """
    Writes the build record read by the plugin. The three sbomble.source.* properties are what the plugin
    reports; the counts are recorded too, as operational detail (the plugin ignores keys it does not read).
    """
    lines = [
        "# The GHSA build record, produced by build-or-refresh-ghsa.py. Do not edit by hand.",
        f"sbomble.source.url={info['sbomble.source.url']}",
        f"sbomble.source.version={info['sbomble.source.version']}",
        f"sbomble.source.published={info['sbomble.source.published']}",
        f"ghsa.advisory.count={advisory_count}",
        f"ghsa.cve.count={cve_count}",
    ]
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Build or refresh the local GHSA copy this plugin reads.")
    parser.add_argument("--offline", action="store_true",
                        help="skip the git clone/pull and rebuild the resources from the existing .ghsa")
    args = parser.parse_args()

    if args.offline:
        if not os.path.isdir(os.path.join(GHSA_CLONE, ".git")):
            raise SystemExit(f"--offline needs an existing clone in {GHSA_CLONE}, but there is none; run "
                             f"without --offline first")
        print(f"--offline: using the existing clone in {GHSA_CLONE}")
    else:
        clone_or_pull()

    info = source_info()
    print(f"advisory database at commit {info['sbomble.source.version']} ({info['sbomble.source.published']})")

    reviewed_root = os.path.join(GHSA_CLONE, REVIEWED_SUBPATH)
    advisory_count = copy_flat(reviewed_root, GHSA_DEST)
    print(f"copied {advisory_count:,} github-reviewed advisories flat into {GHSA_DEST}")

    mapping = build_index(GHSA_DEST)
    write_index(mapping, INDEX_FILE)
    print(f"wrote {len(mapping):,} CVE->GHSA mappings to {INDEX_FILE}")

    write_properties(info, advisory_count, len(mapping), PROPERTIES_FILE)
    print(f"wrote the build record to {PROPERTIES_FILE}")
    print("done -- rebuild the plugin (mvn -pl plugins/vulnerabilities -am package, at the root of sbomble) to bundle the refreshed copy")


if __name__ == "__main__":
    main()
