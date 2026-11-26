#!/bin/sh
# Copies the plugin jars this build made into ext/, the folder the server loads plugins from.
# Run it after `mvn package`. Another version of a plugin already in ext/ is removed first, so the server
# does not load the same plugin twice.
set -e
cd "$(dirname "$0")/.."
mkdir -p ext
for jar in plugins/*/target/sbomble-*.jar; do
  [ -e "$jar" ] || { echo "no plugin jars built: run mvn package first" >&2; exit 1; }
  module=$(basename "$(dirname "$(dirname "$jar")")")
  rm -f ext/sbomble-"$module"-*.jar
done
cp plugins/*/target/sbomble-*.jar ext/
