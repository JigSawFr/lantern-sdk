#!/usr/bin/env bash
# release_commit.sh with files well over the limit of one argument (128 KiB),
# as c/abi/lantern.abi and sdk.json are: the request must come out whole and
# the contents must decode back to the files.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

mkdir sub
head -c 400000 /dev/urandom | base64 -w0 > big.abi
printf '{"version":"1.2.3"}\n' > "sub/small file.json"

"$here/release_commit.sh" owner/repo release-branch abc123 big.abi "sub/small file.json" > request.json

[ "$(jq -r '.variables.input.branch.branchName' request.json)" = release-branch ]
[ "$(jq -r '.variables.input.expectedHeadOid' request.json)" = abc123 ]
[ "$(jq -r '.variables.input.fileChanges.additions | length' request.json)" = 2 ]
jq -r '.variables.input.fileChanges.additions[0].contents' request.json | base64 -d | cmp - big.abi
jq -r '.variables.input.fileChanges.additions[1].path' request.json | grep -qx 'sub/small file.json'
jq -r '.variables.input.fileChanges.additions[1].contents' request.json | base64 -d | cmp - "sub/small file.json"

if "$here/release_commit.sh" owner/repo branch 2>/dev/null; then
  echo "no file given: it must fail" >&2
  exit 1
fi
echo "release_commit.sh: OK"
