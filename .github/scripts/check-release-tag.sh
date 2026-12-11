#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'Release tag rejected: %s\n' "$1" >&2
  exit 1
}

repo=mkoltsov/home-perimeter
sha_pattern='^[a-f0-9]{40}$'
[[ "${GITHUB_REPOSITORY:-}" == "$repo" && "${GITHUB_EVENT_NAME:-}" == push ]] || fail 'unexpected repository or event'
[[ "${GITHUB_REF:-}" =~ ^refs/tags/perimeter-release-[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || fail 'unexpected release tag name'
[[ "${GITHUB_SHA:-}" =~ $sha_pattern && -n "${GH_TOKEN:-}" ]] || fail 'missing event SHA or API token'

tag_ref="$(gh api --hostname github.com --method GET "repos/$repo/git/ref/${GITHUB_REF#refs/}" \
  --jq 'select(.object.type == "tag") | [.ref, .object.sha] | @tsv')" || fail 'could not read remote release tag'
IFS=$'\t' read -r reported_ref tag_object <<< "$tag_ref"
[[ "$reported_ref" == "$GITHUB_REF" && "$tag_object" =~ $sha_pattern ]] || fail 'expected an exact annotated tag'

tagged_commit="$(gh api --hostname github.com --method GET "repos/$repo/git/tags/$tag_object" \
  --jq 'select(.object.type == "commit") | .object.sha')" || fail 'could not read annotated tag object'
[[ "$tagged_commit" =~ $sha_pattern ]] || fail 'tag must point directly at a commit'
[[ "$GITHUB_SHA" == "$tag_object" || "$GITHUB_SHA" == "$tagged_commit" ]] || fail 'remote tag differs from the push event'
[[ "$(git rev-parse --verify 'HEAD^{commit}')" == "$tagged_commit" ]] || fail 'checkout differs from the tag commit'

main_commit="$(gh api --hostname github.com --method GET "repos/$repo/branches/main" \
  --jq 'select(.name == "main" and .protected == true) | .commit.sha')" || fail 'could not read protected main'
[[ "$main_commit" == "$tagged_commit" ]] || fail 'tag must match the current protected main head'
printf '%s\n' "$tagged_commit"
