#!/usr/bin/env python3
"""
Fetches the data every plugin bundles, by running the fetch-data script of each module under plugins/.

A plugin that bundles data has a script named fetch-data.py or fetch-data.sh in its module directory. It
fetches the data into the module's src/main/resources, where the build picks it up. This script finds
those scripts and runs each from its own directory, in module name order. Run it before `mvn package`:

    python3 scripts/fetch-data.py                      # every plugin
    python3 scripts/fetch-data.py vulnerabilities      # only the named modules

The module scripts take different options, so none are passed on: run a module's script directly to use
its options (for example --offline). A script that fails does not stop the others: every module is
fetched, and this script then exits with 1 if any of them failed, naming them.

Only the Python standard library is used.
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGINS = os.path.join(ROOT, "plugins")
NAMES = ("fetch-data.py", "fetch-data.sh")


def scripts():
    """The fetch-data script of each module, as (module, path), in module name order."""
    found = []
    for module in sorted(os.listdir(PLUGINS)):
        for name in NAMES:
            path = os.path.join(PLUGINS, module, name)
            if os.path.isfile(path):
                found.append((module, path))
    return found


def command(path):
    """How to run a script: a python one with this interpreter, a shell one with bash."""
    if path.endswith(".py"):
        return [sys.executable, path]
    return ["bash", path]


def main(wanted):
    found = scripts()
    unknown = set(wanted) - {module for module, _ in found}
    if unknown:
        raise SystemExit("no fetch-data script in plugins/" + ", plugins/".join(sorted(unknown)))
    failed = []
    for module, path in found:
        if wanted and module not in wanted:
            continue
        print("== " + module + ": " + os.path.basename(path), flush=True)
        status = subprocess.call(command(path), cwd=os.path.dirname(path))
        if status != 0:
            # go on with the others: their data does not depend on this module's
            print("fetch-data failed for " + module + " with exit code " + str(status), file=sys.stderr)
            failed.append(module)
    if failed:
        print("failed: " + ", ".join(failed) + ". The data of the other modules was fetched.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
