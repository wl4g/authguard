#!/usr/bin/env bash

# Delete only dirty package versions belonging to one merged PR; retain the
# untagged platform manifests referenced by promoted multi-architecture indexes.
set -euo pipefail

if [[ $# -lt 4 ]]; then
  echo "usage: $0 <owner/repository> <pull-request> <package-owner> <package>..." >&2
  exit 1
fi

repository=$1
pull_request=$2
package_owner=$3
shift 3
packages=("$@")

pull=$(gh api "/repos/${repository}/pulls/${pull_request}")
jq -e '.merged == true' <<< "${pull}" >/dev/null
current_commit_shas=$(gh api --paginate \
  "/repos/${repository}/pulls/${pull_request}/commits?per_page=100" --jq '.[].sha')
# Include heads removed by force pushes and intermediate commits built by CI.
timeline_commit_shas=$(gh api --paginate \
  "/repos/${repository}/issues/${pull_request}/timeline?per_page=100" \
  --jq '.[] | select(.event == "committed" or .event == "head_ref_force_pushed") | (.sha?, .commit_id?, .before_commit?, .after_commit?) | if type == "object" then .sha else . end | select(type == "string")')
branch=$(jq -r '.head.ref' <<< "${pull}")
created=$(jq -r '.created_at' <<< "${pull}")
merged=$(jq -r '.merged_at' <<< "${pull}")
ci_commit_shas=$(gh api --method GET --paginate \
  "/repos/${repository}/actions/workflows/ci.yml/runs" \
  -f event=pull_request -f branch="${branch}" -f created="${created}..${merged}" -f per_page=100 \
  --jq ".workflow_runs[] | select(.head_repository.full_name == \"${repository}\") | .head_sha")
commit_ids=$(printf '%s\n' "${current_commit_shas}" "${timeline_commit_shas}" "${ci_commit_shas}" \
  | jq -R 'select(test("^[0-9a-f]{40}$")) | .[0:8]' | jq -s 'unique')
jq -e 'length > 0' <<< "${commit_ids}" >/dev/null

owner_type=$(gh api "/users/${package_owner}" --jq .type)
case "${owner_type}" in
  Organization) package_scope=orgs ;;
  User) package_scope=users ;;
  *) echo "Unknown package owner type: ${owner_type}" >&2; exit 1 ;;
esac

temporary_directory=$(mktemp -d)
trap 'rm -rf -- "${temporary_directory}"' EXIT

deleted=0
failed=0
for package in "${packages[@]}"; do
  encoded_package=$(jq -rn --arg name "${package}" '$name | @uri')
  endpoint="/${package_scope}/${package_owner}/packages/container/${encoded_package}/versions"
  if ! gh api --paginate --slurp "${endpoint}?per_page=100" > "${temporary_directory}/versions.json"; then
    failed=$((failed + 1))
    continue
  fi
  jq -r --argjson commits "${commit_ids}" '
    def belongs:
      (if test("^dirty-[0-9a-f]{8}$") then ltrimstr("dirty-")
       elif test("^[0-9]+\\.[0-9]+\\.[0-9]+-dirty\\.[0-9a-f]{8}$") then split("-dirty.")[1]
       else "" end) as $sha | ($commits | index($sha)) != null;
    .[][] | (.metadata.container.tags // []) as $tags
    | select(any($tags[]; belongs))
    | [(.id | tostring), ($tags | join(",")), (all($tags[]; belongs) | tostring)] | @tsv
  ' "${temporary_directory}/versions.json" > "${temporary_directory}/targets.tsv"
  while IFS=$'\t' read -r version_id tags safe_to_delete; do
    if [[ "${safe_to_delete}" != true ]]; then
      echo "::error::Refusing to delete ${package} version ${version_id}: shared tags ${tags}"
      failed=$((failed + 1))
    elif gh api --method DELETE "${endpoint}/${version_id}" >/dev/null; then
      echo "Deleted ghcr.io/${package_owner}/${package}:${tags}"
      deleted=$((deleted + 1))
    else
      failed=$((failed + 1))
    fi
  done < "${temporary_directory}/targets.tsv"
done

echo "Dirty artifact cleanup: ${deleted} version(s) deleted, ${failed} failure(s)."
test "${failed}" -eq 0
