#!/usr/bin/env python3
"""
Builds (or refreshes) every local data source this plugin bundles, by running all the
`build-or-refresh-*.py` scripts that sit beside this one, in order.

At present that is:

  * build-or-refresh-ghsa.py  -- the GitHub Advisory Database copy and the CVE->GHSA index
  * build-or-refresh-kev.py   -- the CISA Known Exploited Vulnerabilities (KEV) catalog

The scripts are discovered (any `build-or-refresh-*.py` added later is picked up automatically) and run
in sorted filename order, which builds the GHSA copy -- and its `cve2ghsa.tsv` index, which the KEV
provider's reverse lookup uses -- before the KEV catalog. Each is run with the same Python interpreter as
this script, and any command-line arguments are forwarded to every script, so

    python3 fetch-data.py            # refresh everything (clone/download + rebuild resources)
    python3 fetch-data.py --offline  # rebuild everything from the existing .ghsa / .kev copies

If any script fails, this one stops immediately with that script's exit code -- a partially built set of
resources is a build problem, reported rather than left half-done.

Only the Python standard library is used.
"""

import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SELF = os.path.basename(os.path.abspath(__file__))


def scripts():
    """The sibling build-or-refresh-*.py scripts to run, in sorted filename order, excluding this one."""
    found = sorted(
        os.path.basename(path)
        for path in glob.glob(os.path.join(HERE, "build-or-refresh-*.py"))
        if os.path.basename(path) != SELF
    )
    return found


def main():
    forwarded = sys.argv[1:]
    todo = scripts()
    if not todo:
        raise SystemExit("no build-or-refresh-*.py scripts found beside " + SELF)

    print(f"running {len(todo)} build script(s): {', '.join(todo)}")
    if forwarded:
        print(f"forwarding arguments to each: {' '.join(forwarded)}")

    for name in todo:
        print(f"\n===== {name} =====")
        result = subprocess.run([sys.executable, os.path.join(HERE, name), *forwarded])
        if result.returncode != 0:
            raise SystemExit(f"{name} failed with exit code {result.returncode}; stopping")

    print(f"\ndone -- all {len(todo)} data source(s) built. Rebuild the plugin (mvn -pl plugins/vulnerabilities -am package, at the root of sbomble) to bundle them.")


if __name__ == "__main__":
    main()
