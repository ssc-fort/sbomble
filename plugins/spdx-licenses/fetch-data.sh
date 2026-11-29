#!/usr/bin/env bash
#
# fetch-data.sh
#
# Fetches the SPDX license list details (json/details) from the latest release of
# https://github.com/spdx/license-list-data and installs them into
#   src/main/resources/licensedata
# A companion metadata file
#   src/main/resources/licensedata.properties
# records which release the data was taken from.
#
# If the data folder and the properties file already exist and already refer to the
# latest available release, nothing is done (use --force to refresh anyway).
# Otherwise the existing data is replaced.
#
# Usage:
#   ./fetch-data.sh [--force] [--tag vX.Y.Z] [--help]
#
# Requirements: bash, curl, tar (python3 or jq is used to parse the GitHub API
# response if available; a grep/sed fallback is used otherwise).

set -euo pipefail

# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

REPO_OWNER="spdx"
REPO_NAME="license-list-data"
GITHUB_REPO="${REPO_OWNER}/${REPO_NAME}"
# folder inside the release archive that is extracted
ARCHIVE_SUBDIR="json/details"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESOURCES_DIR="${SCRIPT_DIR}/src/main/resources"
DATA_DIR="${RESOURCES_DIR}/licensedata"
PROPERTIES_FILE="${RESOURCES_DIR}/licensedata.properties"

FORCE=0
REQUESTED_TAG=""

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

log()  { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
fetch-data.sh -- update the bundled SPDX license data.

Fetches the json/details folder from the latest release of
https://github.com/spdx/license-list-data and installs it into
src/main/resources/licensedata, and records the release in
src/main/resources/licensedata.properties.

Options:
  -f, --force        update even if the bundled data is already up to date
  -t, --tag <tag>    use this release tag (e.g. v3.28.0) instead of the latest
  -h, --help         show this help

Environment:
  GITHUB_TOKEN       optional, used to avoid GitHub API rate limiting
USAGE
}

require() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

# Extract the "tag_name" value from a GitHub release JSON document read on stdin.
parse_tag_name() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name",""))'
  elif command -v jq >/dev/null 2>&1; then
    jq -r '.tag_name // empty'
  else
    tr ',' '\n' | grep -m1 '"tag_name"' | sed -e 's/.*"tag_name"[[:space:]]*:[[:space:]]*"//' -e 's/".*//'
  fi
}

# Resolve the tag of the latest release.
# Primary strategy: follow the redirect of .../releases/latest, which lands on
# .../releases/tag/<tag>. This needs no JSON parsing and is not rate limited.
# Fallback: the GitHub REST API (rate limited to 60 requests/hour per IP unless
# GITHUB_TOKEN is set).
resolve_latest_tag() {
  local effective tag json
  effective="$(curl -fsSL -o /dev/null -w '%{url_effective}' \
      "https://github.com/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
  case "$effective" in
    */releases/tag/*)
      tag="${effective##*/releases/tag/}"
      tag="${tag%%\?*}"
      ;;
  esac
  if [ -z "${tag:-}" ]; then
    json="$(curl -fsSL \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' \
        ${GITHUB_TOKEN:+-H "Authorization: Bearer ${GITHUB_TOKEN}"} \
        "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
    [ -n "$json" ] && tag="$(printf '%s' "$json" | parse_tag_name)"
  fi
  printf '%s' "${tag:-}"
}

# The commit a release tag points at, empty if it cannot be resolved.
#
# git ls-remote asks the repository directly, needs no clone and is not rate limited. An annotated tag
# answers with two lines: the tag object, and the commit it peels to, which is the one that is wanted and
# is marked with "^{}". The GitHub API is the fallback for a machine without git.
resolve_commit() {
  local tag="$1" line commit="" json
  if command -v git >/dev/null 2>&1; then
    while IFS=$'\t' read -r sha ref; do
      case "$ref" in
        *"^{}") commit="$sha" ;;                       # the commit an annotated tag points at
        *)      [ -z "$commit" ] && commit="$sha" ;;   # a lightweight tag is the commit itself
      esac
    done <<EOF
$(git ls-remote "https://github.com/${GITHUB_REPO}" "refs/tags/${tag}" "refs/tags/${tag}^{}" 2>/dev/null)
EOF
  fi
  if [ -z "$commit" ]; then
    json="$(curl -fsSL \
        -H 'Accept: application/vnd.github+json' \
        ${GITHUB_TOKEN:+-H "Authorization: Bearer ${GITHUB_TOKEN}"} \
        "https://api.github.com/repos/${GITHUB_REPO}/commits/${tag}" 2>/dev/null || true)"
    if [ -n "$json" ]; then
      if command -v python3 >/dev/null 2>&1; then
        commit="$(printf '%s' "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("sha",""))' 2>/dev/null)"
      else
        commit="$(printf '%s' "$json" | tr ',' '\n' | grep -m1 '"sha"' | sed -e 's/.*"sha"[[:space:]]*:[[:space:]]*"//' -e 's/".*//')"
      fi
    fi
  fi
  printf '%s' "$commit"
}

# Read a property value from a java properties file: read_property <file> <key>
read_property() {
  local file="$1" key="$2"
  [ -f "$file" ] || return 0
  sed -n -E "s/^[[:space:]]*${key}[[:space:]]*[=:][[:space:]]*(.*)[[:space:]]*$/\1/p" "$file" | tail -n 1
}

# Number of *.json files directly inside a folder (0 if the folder does not exist).
count_json() {
  local dir="$1"
  [ -d "$dir" ] || { printf '0\n'; return 0; }
  find "$dir" -maxdepth 1 -type f -name '*.json' | wc -l | tr -d '[:space:]'
}

cleanup() {
  local status=$?
  if [ -n "${TMP_DIR:-}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}" 2>/dev/null || true
  fi
  # do not let the cleanup itself change the exit status
  return $status
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# arguments
# ---------------------------------------------------------------------------

while [ $# -gt 0 ]; do
  case "$1" in
    -f|--force) FORCE=1; shift ;;
    -t|--tag)   REQUESTED_TAG="${2:-}"; [ -n "$REQUESTED_TAG" ] || die "--tag requires a value"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *)          die "unknown option: $1 (try --help)" ;;
  esac
done

require curl
require tar

# ---------------------------------------------------------------------------
# 1. work out which release to use
# ---------------------------------------------------------------------------

if [ -n "$REQUESTED_TAG" ]; then
  TAG="$REQUESTED_TAG"
  log "Using requested release tag: ${TAG}"
else
  log "Querying latest release of ${GITHUB_REPO} ..."
  TAG="$(resolve_latest_tag)"
  [ -n "$TAG" ] || die "could not determine the latest release tag of ${GITHUB_REPO} (network problem or GitHub API rate limit -- retry, set GITHUB_TOKEN, or pass --tag <tag>)"
  log "Latest release: ${TAG}"
fi

RELEASE_URL="https://github.com/${GITHUB_REPO}/releases/tag/${TAG}"
VERSION="${TAG#v}"
DATABASE_URL="https://github.com/${GITHUB_REPO}/"

# ---------------------------------------------------------------------------
# 2. is an update needed?
# ---------------------------------------------------------------------------

CURRENT_URL="$(read_property "$PROPERTIES_FILE" url || true)"

if [ "$FORCE" -eq 0 ] \
   && [ -f "$PROPERTIES_FILE" ] \
   && [ -d "$DATA_DIR" ] \
   && [ "$(count_json "$DATA_DIR")" -gt 0 ] \
   && [ "$CURRENT_URL" = "$RELEASE_URL" ]; then
  log "License data is already up to date (${TAG}). Nothing to do; use --force to refresh."
  exit 0
fi

if [ -n "$CURRENT_URL" ]; then
  log "Installed license data: ${CURRENT_URL}"
fi
log "Updating license data to ${TAG} ..."

# ---------------------------------------------------------------------------
# 3. download and extract json/details from the release archive
# ---------------------------------------------------------------------------

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/spdx-license-data.XXXXXXXX")"
ARCHIVE="${TMP_DIR}/license-list-data.tar.gz"
EXTRACT_DIR="${TMP_DIR}/extracted"
mkdir -p "$EXTRACT_DIR"

TARBALL_URL="https://codeload.github.com/${GITHUB_REPO}/tar.gz/refs/tags/${TAG}"
log "Downloading ${TARBALL_URL} ..."
curl -fsSL --retry 3 --retry-delay 2 -o "$ARCHIVE" "$TARBALL_URL" \
  || die "download failed: ${TARBALL_URL}"

log "Extracting ${ARCHIVE_SUBDIR} ..."
# GNU tar needs --wildcards to match patterns; bsdtar (the default on macOS) matches
# patterns out of the box and does not know that option.
TAR_WILDCARDS=""
if tar --version 2>&1 | head -n 1 | grep -qi 'gnu tar'; then
  TAR_WILDCARDS="--wildcards"
fi
# the archive has a single top level directory (<repo>-<sha>/), which is stripped
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR" --strip-components=1 \
    ${TAR_WILDCARDS} "*/${ARCHIVE_SUBDIR}/*.json" \
  || die "could not extract ${ARCHIVE_SUBDIR} from the release archive"

SRC_DIR="${EXTRACT_DIR}/${ARCHIVE_SUBDIR}"
[ -d "$SRC_DIR" ] || die "the release archive does not contain ${ARCHIVE_SUBDIR}"

FILE_COUNT="$(count_json "$SRC_DIR")"
[ "$FILE_COUNT" -gt 0 ] || die "no license detail files found in ${ARCHIVE_SUBDIR}"
log "Found ${FILE_COUNT} license detail files."

# ---------------------------------------------------------------------------
# 4. install (replacing any existing data)
# ---------------------------------------------------------------------------

mkdir -p "$RESOURCES_DIR"
STAGING_DIR="${RESOURCES_DIR}/.licensedata.new.$$"
rm -rf "$STAGING_DIR"
mv "$SRC_DIR" "$STAGING_DIR"

if [ -d "$DATA_DIR" ]; then
  OLD_DIR="${RESOURCES_DIR}/.licensedata.old.$$"
  rm -rf "$OLD_DIR" 2>/dev/null || true
  mv "$DATA_DIR" "$OLD_DIR"
  mv "$STAGING_DIR" "$DATA_DIR"
  # removing the previous copy must not fail the update -- the new data is in place
  rm -rf "$OLD_DIR" 2>/dev/null \
    || warn "could not remove the previous license data in ${OLD_DIR}, please delete it manually"
else
  mv "$STAGING_DIR" "$DATA_DIR"
fi

# ---------------------------------------------------------------------------
# 5. write the metadata file
# ---------------------------------------------------------------------------

log "Resolving the commit ${TAG} points at ..."
COMMIT="$(resolve_commit "$TAG")"
if [ -z "$COMMIT" ]; then
  warn "could not resolve the commit of ${TAG}; the provenance record will not name one"
else
  log "Commit: ${COMMIT}"
fi

cat > "$PROPERTIES_FILE" <<EOF
# Where the license data in src/main/resources/licensedata came from, written by
# fetch-data.sh. Do not edit: it is the provenance record the plugin reports, and an edit here
# is a claim about data this file did not fetch.
#
# database  the project the license list is published in
# release   the release the data was taken from
# date      when it was taken, UTC
# url       that release
# commit    the commit the release tag points at, which is what pins the data exactly
database=${DATABASE_URL}
release=${TAG}
date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
url=${RELEASE_URL}
commit=${COMMIT}
licenseCount=${FILE_COUNT}
EOF

log "Installed ${FILE_COUNT} license detail files in ${DATA_DIR}"
log "Wrote ${PROPERTIES_FILE}"
log "Done."
