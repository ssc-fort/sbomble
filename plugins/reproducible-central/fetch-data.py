#!/usr/bin/env python3
"""
Builds (or refreshes) the local reproducibility index this plugin reads, from the
Reproducible Central repository (https://github.com/jvm-repo-rebuild/reproducible-central).

Reproducible Central rebuilds releases published on Maven Central from source and compares the result with the
published files. For each rebuilt release, its content/<groupId path>/<artifactId>/ folder holds:

  * <name>-<version>.buildinfo     -- the rebuild's outputs: for every artifact (groupId:artifactId) the files it
                                      produced, each with its length and sha512;
  * <name>-<version>.buildcompare  -- the result of comparing those files with the ones on Maven Central:
                                      okFiles (identical), koFiles (different), ignoredFiles, missingFiles.

A release may produce several artifacts (a multi-module build), and an sbt build may have one .buildinfo per
artifact next to a single .buildcompare, so artifacts are matched to a comparison by FILE NAME, not by the name of
the record.

This script clones -- or, if it is already there, updates -- a sparse copy of only the .buildinfo and .buildcompare
files into a local folder `.reproducible-central`, then writes two resources:

  * src/main/resources/reproducible-central/<groupid>/<artifactid>.tsv   (both lower-cased)
        one file per groupId:artifactId, with one line per version of it for which a rebuild has been attempted,
        i.e. that is covered by a .buildcompare. Tab-separated, sorted by key:

            key  succeeded  file  sha512  buildcompare  buildinfo

        The index is sharded by artifact so the plugin reads only the (small) file of the artifact it is asked
        about, instead of holding ~450k rows in memory. The jar compresses the files.

        key           groupId:artifactId:version
        succeeded     true iff none of the artifact's files is in koFiles or missingFiles, and at least one is in
                      okFiles (ignored files count neither way)
        file          the artifact's main file: <artifactId>-<version>.jar, else the classifier-less file of another
                      type (.war, .aar, .zip, ...), else <artifactId>-<version>.pom
        sha512        the sha512 the .buildinfo records for that file -- the hash of the REBUILT file, which equals
                      the published file's hash iff the file was found identical (i.e. is in okFiles)
        buildcompare  path of the comparison record in the repository, e.g. content/com/google/code/gson/gson-parent-2.13.0.buildcompare
        buildinfo     path of the build record the file and sha512 come from

        An artifact version that is not in the index has not been rebuilt (no .buildcompare covers it).

  * src/main/resources/reproducible-central.properties
        the build record: sbomble.source.url, sbomble.source.version (the HEAD commit of the clone) and
        sbomble.source.published (that commit's timestamp), plus counts. The plugin prefixes the first three to
        every answer.

`.reproducible-central` and both resources are regenerable and git-ignored: run this script before building the
plugin. The plugin refuses to start if the resources are missing (JVMReproducibleCentralDataProvider#init).

Usage:
    python3 fetch-data.py            # clone/update, then rebuild the resources
    python3 fetch-data.py --offline  # skip git, rebuild from the existing clone

Only the Python standard library is used; git must be on the PATH.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys

REPO_GIT_URL = "https://github.com/jvm-repo-rebuild/reproducible-central.git"
REPO_WEB_URL = "https://github.com/jvm-repo-rebuild/reproducible-central"
CONTENT = "content"
# non-cone sparse checkout: only the records the index is built from (not the buildspecs, READMEs, badges, ...)
SPARSE_PATTERNS = ["/content/**/*.buildinfo", "/content/**/*.buildcompare"]

HERE = os.path.dirname(os.path.abspath(__file__))
CLONE = os.path.join(HERE, ".reproducible-central")
RESOURCES = os.path.join(HERE, "src", "main", "resources")
INDEX_DIR = os.path.join(RESOURCES, "reproducible-central")
SHARD_SUFFIX = ".tsv"
PROPERTIES_FILE = os.path.join(RESOURCES, "reproducible-central.properties")

BUILDINFO = ".buildinfo"
BUILDCOMPARE = ".buildcompare"
# classifier-less files that are never an artifact's main file: the pom (the last resort), signatures, checksums,
# and gradle module metadata
NOT_MAIN_EXTENSIONS = (".pom", ".asc", ".md5", ".sha1", ".sha256", ".sha512", ".module")

# outputs.<i>.coordinates=g:a  /  outputs.<i>.<j>.<field>=...  (current format, one block per artifact)
COORDINATES = re.compile(r"^outputs\.(\d+)\.coordinates$")
NESTED = re.compile(r"^outputs\.(\d+)\.(\d+)\.(groupId|filename|checksums\.sha512)$")
# outputs.<i>.<field>=...  (older single-level format: a flat list of files, no coordinates)
FLAT = re.compile(r"^outputs\.(\d+)\.(groupId|filename|checksums\.sha512)$")


# ------------------------------------------------------------------------------------------------------------------
# git
# ------------------------------------------------------------------------------------------------------------------

def _git(args, cwd=None, capture=False):
    """Runs a git command, raising a clear error if git is missing or the command fails."""
    try:
        result = subprocess.run(["git", *args], cwd=cwd, check=True,
                                stdout=subprocess.PIPE if capture else None, text=True)
    except FileNotFoundError:
        raise SystemExit("git is required but was not found on the PATH")
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"git {' '.join(args)} failed with exit code {error.returncode}")
    return result.stdout.strip() if capture else None


def clone_or_pull():
    """
    Clones Reproducible Central into .reproducible-central, or updates the clone if it is already there. A shallow,
    blobless clone with a sparse checkout of only the .buildinfo and .buildcompare files keeps the download small.
    """
    if os.path.isdir(os.path.join(CLONE, ".git")):
        print(f"updating the existing clone in {CLONE}")
        _git(["fetch", "--depth", "1", "origin", "HEAD"], cwd=CLONE)
        _git(["reset", "--hard", "FETCH_HEAD"], cwd=CLONE)
    else:
        print(f"cloning {REPO_GIT_URL} into {CLONE} (shallow, .buildinfo and .buildcompare files only)")
        _git(["clone", "--depth", "1", "--filter=blob:none", "--no-checkout", REPO_GIT_URL, CLONE])
        _git(["sparse-checkout", "set", "--no-cone", *SPARSE_PATTERNS], cwd=CLONE)
        _git(["checkout"], cwd=CLONE)


def source_info():
    """The build record of the clone: the repository URL, the HEAD commit, and that commit's timestamp."""
    return {
        "sbomble.source.url": REPO_WEB_URL,
        "sbomble.source.version": _git(["rev-parse", "HEAD"], cwd=CLONE, capture=True),
        "sbomble.source.published": _git(["show", "-s", "--format=%cI", "HEAD"], cwd=CLONE, capture=True),
    }


# ------------------------------------------------------------------------------------------------------------------
# parsing the records
# ------------------------------------------------------------------------------------------------------------------

def read_properties(path):
    """
    Reads a .buildinfo / .buildcompare file: key=value lines, '#' comments, values optionally double-quoted.
    Both are written by shell scripts / maven, not by java.util.Properties, so no escapes are interpreted.
    """
    props = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            props[key.strip()] = value
    return props


def file_list(value):
    """A space-separated list of file names, as in okFiles="a.pom a.jar"."""
    return set(value.split()) if value else set()


def parse_buildcompare(path):
    """The comparison result: the release version and the file name sets."""
    props = read_properties(path)
    return {
        "version": props.get("version"),
        "ok": file_list(props.get("okFiles")),
        "ko": file_list(props.get("koFiles")) | file_list(props.get("missingFiles")),
        "ignored": file_list(props.get("ignoredFiles")),
    }


def parse_buildinfo(path):
    """
    The artifacts a rebuild produced: a list of (groupId, artifactId, {filename: sha512}). The release version is
    returned too (it is absent from some gradle buildinfos).

    In the current format each artifact is a block outputs.<i>.coordinates=g:a with files outputs.<i>.<j>.*. In the
    older flat format there are no coordinates, only files outputs.<i>.*; their artifact is the record's own
    group-id:artifact-id where the file name starts with <artifact-id>-<version>, and otherwise is inferred from the
    pom files of the list (a multi-module build listed flat), see _split_flat.
    """
    props = read_properties(path)
    version = props.get("version")
    group = props.get("group-id")
    artifact = props.get("artifact-id")

    coordinates, nested, flat = {}, {}, {}
    for key, value in props.items():
        match = COORDINATES.match(key)
        if match:
            coordinates[int(match.group(1))] = value.strip()
            continue
        match = NESTED.match(key)
        if match:
            nested.setdefault(int(match.group(1)), {}).setdefault(int(match.group(2)), {})[match.group(3)] = value
            continue
        match = FLAT.match(key)
        if match:
            flat.setdefault(int(match.group(1)), {})[match.group(2)] = value

    artifacts = []
    if coordinates:
        for i in sorted(coordinates):
            ga = coordinates[i].split(":")
            if len(ga) < 2:
                continue
            files = {}
            for j in sorted(nested.get(i, {})):
                entry = nested[i][j]
                if entry.get("filename"):
                    files[entry["filename"]] = entry.get("checksums.sha512", "")
            if files:
                artifacts.append((ga[0], ga[1], files))
    elif flat and group and artifact:
        artifacts.extend(_split_flat(group, artifact, version, [flat[i] for i in sorted(flat)]))
    return version, artifacts


def _split_flat(group, artifact, version, entries):
    """
    Groups a flat list of output files by artifact. The artifact ids are the record's own artifact-id and the
    prefixes of the pom files named <prefix>-<version>.pom; each file goes to the longest artifact id it starts with
    (followed by '-<version>'). Files that match no artifact id are dropped.
    """
    ids = {artifact}
    if version:
        suffix = f"-{version}.pom"
        for entry in entries:
            name = entry.get("filename", "")
            if name.endswith(suffix):
                ids.add(name[: -len(suffix)])
    by_id = {}
    for entry in entries:
        name = entry.get("filename")
        if not name:
            continue
        owner = None
        for candidate in ids:
            prefix = f"{candidate}-{version}" if version else f"{candidate}-"
            if name.startswith(prefix) and (owner is None or len(candidate) > len(owner)):
                owner = candidate
        if owner is None:
            continue
        files_group = entry.get("groupId") or group
        by_id.setdefault((files_group, owner), {})[name] = entry.get("checksums.sha512", "")
    return [(g, a, files) for (g, a), files in by_id.items()]


def artifact_version(artifact, files, release_versions):
    """
    The version of an artifact, from its pom file <artifactId>-<version>.pom where it has one (the release version
    is not always the artifact's: a release may bundle modules versioned independently), otherwise the release
    version that its files are named with. None if it cannot be determined.
    """
    prefix = artifact + "-"
    for name in files:
        if name.startswith(prefix) and name.endswith(".pom"):
            return name[len(prefix):-len(".pom")]
    for version in release_versions:
        if version and any(name.startswith(f"{prefix}{version}.") or name.startswith(f"{prefix}{version}-")
                           for name in files):
            return version
    return None


def main_file(artifact, version, files):
    """
    The artifact's main file: <artifactId>-<version>.jar, else the classifier-less file of another type (not the
    pom), else <artifactId>-<version>.pom. None if there is none of these.
    """
    base = f"{artifact}-{version}"
    if base + ".jar" in files:
        return base + ".jar"
    # a classifier-less file is <base>.<extension>; a classified one is <base>-<classifier>.<extension>
    others = sorted(name for name in files
                    if name.startswith(base + ".") and not name.endswith(NOT_MAIN_EXTENSIONS))
    if others:
        return others[0]
    if base + ".pom" in files:
        return base + ".pom"
    return None


def build_index(content_root, repo_root):
    """
    Walks the content folder and returns ({key: row}, stats). Each folder is handled on its own: every artifact
    produced by a .buildinfo there is matched to the .buildcompare there that mentions its files -- the one named
    like the .buildinfo if that does, otherwise the first (by name) that does.
    """
    index, ranks = {}, {}
    stats = {"buildinfo": 0, "buildcompare": 0, "artifacts": 0, "not_compared": 0, "no_version": 0,
             "no_main_file": 0, "duplicates": 0}

    for folder, _dirs, names in os.walk(content_root):
        infos = sorted(n for n in names if n.endswith(BUILDINFO))
        compares = sorted(n for n in names if n.endswith(BUILDCOMPARE))
        if not infos:
            continue
        stats["buildinfo"] += len(infos)
        stats["buildcompare"] += len(compares)
        parsed_compares = {}
        for name in compares:
            try:
                parsed_compares[name] = parse_buildcompare(os.path.join(folder, name))
            except OSError as error:
                print(f"warning: cannot read {name}: {error}", file=sys.stderr)

        for info_name in infos:
            info_path = os.path.join(folder, info_name)
            try:
                release_version, artifacts = parse_buildinfo(info_path)
            except OSError as error:
                print(f"warning: cannot read {info_name}: {error}", file=sys.stderr)
                continue
            same_name = info_name[: -len(BUILDINFO)] + BUILDCOMPARE
            ordered = ([same_name] if same_name in parsed_compares else []) + \
                      [n for n in sorted(parsed_compares) if n != same_name]
            if not release_version and same_name in parsed_compares:
                # some (gradle) buildinfos do not record the release version; its comparison does
                release_version = parsed_compares[same_name]["version"]

            for group, artifact, files in artifacts:
                stats["artifacts"] += 1
                versions = [release_version] + [parsed_compares[n]["version"] for n in ordered]
                version = artifact_version(artifact, files, versions)
                if not version:
                    stats["no_version"] += 1
                    continue
                main = main_file(artifact, version, files)
                if not main:
                    stats["no_main_file"] += 1
                    continue
                own = set(files)
                compare_name = next((n for n in ordered
                                     if own & (parsed_compares[n]["ok"] | parsed_compares[n]["ko"]
                                               | parsed_compares[n]["ignored"])), None)
                if compare_name is None:
                    stats["not_compared"] += 1
                    continue
                compare = parsed_compares[compare_name]
                succeeded = not (own & compare["ko"]) and bool(own & compare["ok"])

                key = f"{group}:{artifact}:{version}"
                row = (key, "true" if succeeded else "false", main, files[main] or "",
                       os.path.relpath(os.path.join(folder, compare_name), repo_root).replace(os.sep, "/"),
                       os.path.relpath(info_path, repo_root).replace(os.sep, "/"))
                # the same artifact version can be listed by more than one record (e.g. a release that bundles an
                # older version of a module): prefer the record whose release version is the artifact's own, then
                # the first by path, so the choice does not depend on the order the folders are walked in
                rank = (release_version != version, row[5])
                if key in index:
                    stats["duplicates"] += 1
                    if rank >= ranks[key]:
                        continue
                index[key] = row
                ranks[key] = rank
    return index, stats


def shard_path(group, artifact):
    """
    The index file of an artifact, relative to the index folder: <groupid>/<artifactid>.tsv, lower-cased so the
    layout is the same on case-insensitive file systems (the rows carry the exact key). The plugin computes the same
    path (ReproducibleCentralIndex#shardResource).
    """
    return f"{group.lower()}/{artifact.lower()}{SHARD_SUFFIX}"


def write_index(index, folder):
    """
    Writes the index as one TSV file per groupId:artifactId (see shard_path), rows sorted by key. The folder is
    emptied first, so artifacts that have dropped out of the repository do not linger. Returns the number of files.
    """
    if os.path.isdir(folder):
        shutil.rmtree(folder)
    shards = {}
    for key in sorted(index):
        group, artifact, _version = key.split(":", 2)
        shards.setdefault(shard_path(group, artifact), []).append(index[key])
    for relative, rows in shards.items():
        path = os.path.join(folder, *relative.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write("\t".join(row) + "\n")
    return len(shards)


def write_properties(info, index, shard_count, stats, path):
    """
    Writes the build record read by the plugin. The three sbomble.source.* properties are what the plugin reports;
    the counts are recorded as operational detail (the plugin ignores keys it does not read).
    """
    succeeded = sum(1 for row in index.values() if row[1] == "true")
    lines = [
        "# The Reproducible Central build record, produced by fetch-data.py. "
        "Do not edit by hand.",
        f"sbomble.source.url={info['sbomble.source.url']}",
        f"sbomble.source.version={info['sbomble.source.version']}",
        f"sbomble.source.published={info['sbomble.source.published']}",
        f"reproducible-central.artifacts.count={len(index)}",
        f"reproducible-central.artifacts.succeeded={succeeded}",
        f"reproducible-central.ga.count={shard_count}",
        f"reproducible-central.buildinfo.count={stats['buildinfo']}",
        f"reproducible-central.buildcompare.count={stats['buildcompare']}",
    ]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Build or refresh the Reproducible Central index this plugin reads.")
    parser.add_argument("--offline", action="store_true",
                        help="skip the git clone/update and rebuild the resources from the existing clone")
    args = parser.parse_args()

    if args.offline:
        if not os.path.isdir(os.path.join(CLONE, ".git")):
            raise SystemExit(f"--offline needs an existing clone in {CLONE}, but there is none; "
                             f"run without --offline first")
        print(f"--offline: using the existing clone in {CLONE}")
    else:
        clone_or_pull()

    content_root = os.path.join(CLONE, CONTENT)
    if not os.path.isdir(content_root):
        raise SystemExit(f"there is no {CONTENT} folder in {CLONE}; the clone may be incomplete -- "
                         f"try again without --offline")

    info = source_info()
    print(f"Reproducible Central at commit {info['sbomble.source.version']} ({info['sbomble.source.published']})")

    index, stats = build_index(content_root, CLONE)
    print(f"read {stats['buildinfo']:,} .buildinfo and {stats['buildcompare']:,} .buildcompare records, "
          f"{stats['artifacts']:,} artifacts")
    print(f"  skipped: {stats['not_compared']:,} not covered by a .buildcompare, {stats['no_version']:,} without a "
          f"version, {stats['no_main_file']:,} without a main file; {stats['duplicates']:,} duplicate versions")

    shard_count = write_index(index, INDEX_DIR)
    succeeded = sum(1 for row in index.values() if row[1] == "true")
    print(f"wrote {len(index):,} rebuilt versions ({succeeded:,} reproducible) of {shard_count:,} artifacts "
          f"to {INDEX_DIR}")

    write_properties(info, index, shard_count, stats, PROPERTIES_FILE)
    print(f"wrote the build record to {PROPERTIES_FILE}")
    print("done -- rebuild the plugin (mvn -pl plugins/reproducible-central -am package, at the root of sbomble) to bundle the refreshed index")


if __name__ == "__main__":
    main()
