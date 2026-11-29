#!/bin/sh
# Copies the plugin jars this build made into ext/, the folder the server loads plugins from. Run it after
# `mvn package`.
#
#   scripts/install-plugins.sh          removes every jar from ext/ first, so the server loads exactly the
#                                       plugins of this build
#   scripts/install-plugins.sh --keep   keeps the jars that are not from this build, and removes only other
#                                       versions of this build's plugins
#
# Each jar removed is listed.
set -e
cd "$(dirname "$0")/.."

keep=false
case "${1:-}" in
  "") ;;
  --keep) keep=true ;;
  *) echo "usage: $0 [--keep]" >&2; exit 2 ;;
esac

set -- plugins/*/target/sbomble-*.jar
[ -e "$1" ] || { echo "no plugin jars built: run mvn package first" >&2; exit 1; }

mkdir -p ext
if [ "$keep" = true ]; then
  for jar in "$@"; do
    module=$(basename "$(dirname "$(dirname "$jar")")")
    for old in ext/sbomble-"$module"-[0-9]*.jar; do
      if [ -e "$old" ]; then rm "$old"; echo "removed $old"; fi
    done
  done
else
  for old in ext/*.jar; do
    if [ -e "$old" ]; then rm "$old"; echo "removed $old"; fi
  done
fi
cp "$@" ext/
