#!/usr/bin/env bash
# Installs a Dart SDK on a Linux runner, from the archive dart.dev publishes,
# after checking its SHA-256 against the one the workflow states, and puts it
# on the PATH of the steps that follow.
#
#   install-dart.sh <version> <sha256>
set -euo pipefail

version=$1
sha256=$2
url="https://storage.googleapis.com/dart-archive/channels/stable/release/${version}/sdk/dartsdk-linux-x64-release.zip"
target=${RUNNER_TEMP:-$PWD}

curl --fail --silent --show-error --location --retry 3 --output "$target/dart.zip" "$url"
echo "$sha256  $target/dart.zip" | sha256sum --check --status \
  || { echo "install-dart: the archive's SHA-256 is not the one stated" >&2; exit 1; }
unzip -q "$target/dart.zip" -d "$target"
rm "$target/dart.zip"
echo "$target/dart-sdk/bin" >> "$GITHUB_PATH"
"$target/dart-sdk/bin/dart" --version
