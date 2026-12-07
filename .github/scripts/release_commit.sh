#!/usr/bin/env bash
# The body of GitHub's createCommitOnBranch request that brings the files
# made from the release version along on the release pull request
# (release-please.yml). The files go through jq as files (`--rawfile`), never
# as an argument: the ABI dump and sdk.json are far over the 128 KiB a single
# argument may hold, which made the shell fail with "Argument list too long".
#
#   release_commit.sh <owner/repo> <branch> <head oid> <file>...
#
# Prints the JSON request on the standard output.
set -euo pipefail

if [ "$#" -lt 4 ]; then
  echo "usage: release_commit.sh <owner/repo> <branch> <head oid> <file>..." >&2
  exit 2
fi
repo=$1
branch=$2
head=$3
shift 3

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

n=0
for file in "$@"; do
  n=$((n + 1))
  base64 -w0 "$file" > "$work/$n.b64"
  jq -n --arg path "$file" --rawfile contents "$work/$n.b64" '{path: $path, contents: $contents}' > "$work/$n.json"
done
jq -s . "$work"/*.json > "$work/additions.json"

jq -n --arg repo "$repo" --arg branch "$branch" --arg head "$head" --slurpfile additions "$work/additions.json" '{
  query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
  variables: { input: {
    branch: { repositoryNameWithOwner: $repo, branchName: $branch },
    expectedHeadOid: $head,
    message: { headline: "chore(release): the lock file, the ABI dump and sdk.json at the new version" },
    fileChanges: { additions: $additions[0] }
  } }
}'
