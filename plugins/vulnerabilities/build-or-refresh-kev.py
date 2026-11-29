#!/usr/bin/env python3
"""
Builds (or refreshes) the local copy of the CISA Known Exploited Vulnerabilities (KEV) catalog this
plugin reads.

It downloads -- or, if it is already there, re-downloads (updates) -- the JSON version of the KEV catalog
into a local folder `.kev`, then populates this plugin's resources from it:

  * src/main/resources/kev/known_exploited_vulnerabilities.json
                                        -- the KEV catalog, copied verbatim, read from the classpath by
                                           the plugin (io.sbomble.plugin.ghsa.KEVVulnerabilityDataProvider).
  * src/main/resources/kev.properties   -- the build record: sbomble.source.url (the catalog's human-facing
                                           URL), sbomble.source.version (the catalog's `catalogVersion`) and
                                           sbomble.source.published (the catalog's `dateReleased`). The
                                           plugin prefixes these to every answer.

Both resources, and the `.kev` download, are large and regenerable, so they are git-ignored: run this
script before building the plugin to populate (or update) them. The plugin refuses to start if they are
missing (KEVVulnerabilityDataProvider#init), so a build without them is caught.

This is the KEV counterpart of build-or-refresh-ghsa.py. Unlike GHSA, which publishes its database as a git
repository, CISA publishes the KEV catalog as a single JSON document, so this script downloads that one
file rather than cloning a repository.

The KEV data answers CVE queries directly; a GHSA (advisory) query is resolved to its CVE(s) through the
shared CVE<->GHSA index that build-or-refresh-ghsa.py produces (src/main/resources/cve2ghsa.tsv), so run
that script too for GHSA-keyed KEV queries to resolve.

Usage:
    python3 build-or-refresh-kev.py            # download .kev, then rebuild the resources
    python3 build-or-refresh-kev.py --offline  # skip the download, rebuild from the existing .kev

Only the Python standard library is used.
"""

import argparse
import json
import os
import shutil
import sys
import urllib.error
import urllib.request

# the machine-readable KEV catalog (the JSON feed; the page a human visits is REPO_WEB_URL below)
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# the URL recorded in the build record and reported by the plugin (the human-facing catalog)
REPO_WEB_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
# the name the catalog is saved under, in .kev and in the bundled resources
CATALOG_FILENAME = "known_exploited_vulnerabilities.json"

# the catalog properties the plugin reports; the build FAILS if either is missing (a schema change), so the
# plugin is never built against a catalog it cannot describe. See validate_catalog.
VERSION_PROPERTY = "catalogVersion"
PUBLISHED_PROPERTY = "dateReleased"

HERE = os.path.dirname(os.path.abspath(__file__))
KEV_DOWNLOAD = os.path.join(HERE, ".kev")
KEV_FILE = os.path.join(KEV_DOWNLOAD, CATALOG_FILENAME)
RESOURCES = os.path.join(HERE, "src", "main", "resources")
KEV_DEST_DIR = os.path.join(RESOURCES, "kev")
KEV_DEST_FILE = os.path.join(KEV_DEST_DIR, CATALOG_FILENAME)
PROPERTIES_FILE = os.path.join(RESOURCES, "kev.properties")


def download():
    """
    Downloads the KEV catalog JSON into .kev, replacing any earlier copy. The download is written to a
    temporary file first and moved into place only once it has arrived in full, so an interrupted download
    never leaves a half-written catalog behind.
    """
    os.makedirs(KEV_DOWNLOAD, exist_ok=True)
    temp = KEV_FILE + ".part"
    print(f"downloading {FEED_URL}")
    try:
        request = urllib.request.Request(FEED_URL, headers={"User-Agent": "sbomble-build-or-refresh-kev"})
        with urllib.request.urlopen(request) as response, open(temp, "wb") as handle:
            shutil.copyfileobj(response, handle)
    except urllib.error.URLError as error:
        if os.path.exists(temp):
            os.remove(temp)
        raise SystemExit(f"could not download the KEV catalog from {FEED_URL}: {error}")
    os.replace(temp, KEV_FILE)
    print(f"saved the KEV catalog to {KEV_FILE}")


def load_catalog(path):
    """Reads and parses the KEV catalog JSON, raising a clear error if it is missing or not valid JSON."""
    if not os.path.isfile(path):
        raise SystemExit(f"the KEV catalog is not at {path}; run without --offline to download it first")
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"could not read the KEV catalog at {path}: {error}")


def validate_catalog(catalog):
    """
    Checks the catalog carries the two properties the plugin reports -- catalogVersion and dateReleased --
    and fails the build if either is missing or blank. CISA may change the catalog's schema; if it does,
    this is where the build stops, with a message that names what went missing, rather than the plugin being
    built against a catalog it cannot describe (see the module docstring, and the plugin's build record).
    """
    if not isinstance(catalog, dict):
        raise SystemExit("the KEV catalog is not a JSON object; the catalog schema may have changed")
    missing = [name for name in (VERSION_PROPERTY, PUBLISHED_PROPERTY)
               if not str(catalog.get(name, "")).strip()]
    if missing:
        raise SystemExit(
            "the KEV catalog is missing the propert"
            + ("y " if len(missing) == 1 else "ies ")
            + ", ".join(missing)
            + " the plugin reports as sbomble.source.version/sbomble.source.published. The CISA KEV "
            + "catalog schema may have changed -- update build-or-refresh-kev.py (and "
            + "KEVVulnerabilityDataProvider) to the new schema.")


def source_info(catalog):
    """The build record of the catalog: the catalog URL, its catalogVersion, and its dateReleased."""
    return {
        "sbomble.source.url": REPO_WEB_URL,
        "sbomble.source.version": str(catalog[VERSION_PROPERTY]).strip(),
        "sbomble.source.published": str(catalog[PUBLISHED_PROPERTY]).strip(),
    }


def copy_catalog(src, dest_dir, dest_file):
    """Copies the downloaded catalog into the bundled resources, emptying the destination directory first."""
    if os.path.isdir(dest_dir):
        shutil.rmtree(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)
    shutil.copyfile(src, dest_file)


def write_properties(info, kev_count, path):
    """
    Writes the build record read by the plugin. The three sbomble.source.* properties are what the plugin
    reports; the count is recorded too, as operational detail (the plugin ignores keys it does not read).
    """
    lines = [
        "# The KEV build record, produced by build-or-refresh-kev.py. Do not edit by hand.",
        f"sbomble.source.url={info['sbomble.source.url']}",
        f"sbomble.source.version={info['sbomble.source.version']}",
        f"sbomble.source.published={info['sbomble.source.published']}",
        f"kev.count={kev_count}",
    ]
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Build or refresh the local KEV catalog this plugin reads.")
    parser.add_argument("--offline", action="store_true",
                        help="skip the download and rebuild the resources from the existing .kev")
    args = parser.parse_args()

    if args.offline:
        if not os.path.isfile(KEV_FILE):
            raise SystemExit(f"--offline needs an existing download at {KEV_FILE}, but there is none; run "
                             f"without --offline first")
        print(f"--offline: using the existing download at {KEV_FILE}")
    else:
        download()

    catalog = load_catalog(KEV_FILE)
    validate_catalog(catalog)
    info = source_info(catalog)
    vulnerabilities = catalog.get("vulnerabilities", [])
    kev_count = len(vulnerabilities) if isinstance(vulnerabilities, list) else 0
    print(f"KEV catalog version {info['sbomble.source.version']} released {info['sbomble.source.published']} "
          f"({kev_count:,} entries)")

    copy_catalog(KEV_FILE, KEV_DEST_DIR, KEV_DEST_FILE)
    print(f"copied the KEV catalog into {KEV_DEST_FILE}")

    write_properties(info, kev_count, PROPERTIES_FILE)
    print(f"wrote the build record to {PROPERTIES_FILE}")
    print("done -- rebuild the plugin (mvn -pl plugins/vulnerabilities -am package, at the root of sbomble) to bundle the refreshed copy")


if __name__ == "__main__":
    main()
