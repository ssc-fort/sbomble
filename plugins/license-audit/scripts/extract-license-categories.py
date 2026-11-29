#!/usr/bin/env python3
"""Extract the license categories of the ScanCode LicenseDB into a tsv resource.

Reads the LicenseDB index -- https://scancode-licensedb.aboutcode.org/index.json,
or a copy of it -- and writes one row per license that has an SPDX id: the id and
the category the LicenseDB curators put it in. An entry whose spdx_license_key is a
LicenseRef is left out, since nothing in an SBOM would be identified by it.

The categories are the LicenseDB's own, not ours: Permissive, Copyleft, Copyleft
Limited, Proprietary Free, Commercial, Non-Commercial, Free Restricted,
Source-available, Public Domain, Patent License, CLA, Unstated License. They are
written as given, so the analysis reports a curated category. The LicenseDB data is CC-BY-4.0.

An exception -- is_exception, e.g. Classpath-exception-2.0 -- is kept: an id can
carry one after a WITH, and the category of the license it modifies is read from
the license, not from the exception.

The index carries no version. The LicenseDB's home page, index.html next to
index.json, says in its footer which ScanCode toolkit release generated the data,
on what date, and from which SPDX license list version. These are written into
the header of the tsv. For a local copy of index.json, index.html must sit beside it.

Usage: extract-license-categories.py <index.json or url> <output.tsv>
"""

import json
import os
import re
import sys
import urllib.request
from collections import Counter

SOURCE = "https://scancode-licensedb.aboutcode.org/index.json"


def is_url(source):
    return source.startswith("http://") or source.startswith("https://")


def read_text(source):
    if is_url(source):
        with urllib.request.urlopen(source) as response:
            return response.read().decode("utf-8")
    with open(source, encoding="utf-8") as f:
        return f.read()


def read(source):
    return json.loads(read_text(source))


def page_of(source):
    """The home page next to the index: index.html in the same directory."""
    if is_url(source):
        return source.rsplit("/", 1)[0] + "/index.html"
    return os.path.join(os.path.dirname(source), "index.html")


def read_version(source):
    """The toolkit release, the date and the SPDX list version from the page footer."""
    page = page_of(source)
    text = re.sub(r"<[^>]*>", "", read_text(page))
    text = re.sub(r"\s+", " ", text)
    generated = re.search(r"Generated with ScanCode toolkit (\S+) on (\d{4}-\d{2}-\d{2})", text)
    spdx = re.search(r"SPDX Licenses list version: ([0-9.]+)", text)
    if not generated or not spdx:
        sys.exit("no version in the footer of " + page)
    return generated.group(1), generated.group(2), spdx.group(1)


def main(source, out):
    entries = read(source)
    toolkit, date, spdx_version = read_version(source)
    categorised = {}
    for entry in entries:
        spdx = entry.get("spdx_license_key") or ""
        category = entry.get("category") or ""
        if not spdx or spdx.startswith("LicenseRef-") or not category:
            continue
        # an id appears once in the index; if that ever changes, the first wins and the
        # count below says how many were dropped
        categorised.setdefault(spdx, (category, bool(entry.get("is_exception"))))

    with open(out, "w", encoding="utf-8") as f:
        f.write("# The license categories of the ScanCode LicenseDB, extracted from\n")
        f.write("# " + source + " by scripts/extract-license-categories.py.\n")
        f.write("# Generated with ScanCode toolkit " + toolkit + " on " + date
                + ", from SPDX license list " + spdx_version + ".\n")
        f.write("#\n")
        f.write("# The data is CC-BY-4.0, (c) nexB Inc. and others, and the categories are\n")
        f.write("# the curators' judgment rather than a classification SPDX publishes.\n")
        f.write("# Columns: the SPDX id, the category as the LicenseDB writes it, and\n")
        f.write("# whether the entry is an exception rather than a license.\n")
        f.write("#\n")
        f.write("# spdxId\tcategory\texception\n")
        for spdx in sorted(categorised, key=str.lower):
            category, exception = categorised[spdx]
            f.write("\t".join([spdx, category, "true" if exception else "false"]) + "\n")

    counts = Counter(category for category, _ in categorised.values())
    print("%d entries, %d with an SPDX id: %s"
          % (len(entries), len(categorised),
             ", ".join("%d %s" % (count, category) for category, count in counts.most_common())))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else SOURCE, sys.argv[2])
