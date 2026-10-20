#!/usr/bin/env bash
#
# Downloads the corpus the oracle reads: 2.4 GB compressed, 11.1 GB extracted.
#
#   ./fetch-corpus.sh [directory]      directory defaults to ./corpus
#
# Both steps resume, so re-run it after an interruption.


set -eo pipefail
cd corpus-oracle


if [ -n "$1" ]; then dest=$1; else dest=corpus; fi

mkdir -p "$dest"

echo "downloading corpus..."
curl -fL -C - --retry 5 -o "$dest/all-sboms.zip" \
  'https://zenodo.org/api/records/16741727/files/all-sboms.zip/content'

# The excluded document is 40.7 GB of the 51.8: defective sbom from sbom-tool due to a bug.

unzip -n -q "$dest/all-sboms.zip" -x 'results-c-cpp/spdx#sbom-tool#libwebsockets.json' -d "$dest"

echo "$(find "$dest" -name '*.json' | wc -l | tr -d ' ') documents unzipped in $dest"
cd -