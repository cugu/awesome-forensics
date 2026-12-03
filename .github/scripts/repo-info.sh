#!/usr/bin/env bash
set -euo pipefail

# Reports GitHub repo metadata and closes PRs that propose a repository under 60 days old.
# Requires: gh CLI authenticated with GITHUB_TOKEN

PR_NUMBER="${1:?Usage: repo-info.sh <pr-number>}"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"
minimum_age_days=60

open_pr_revision() {
  gh api "repos/$REPO/pulls/$PR_NUMBER" \
    --jq 'select(.state == "open") | [.base.ref, .base.sha, .head.sha] | @tsv'
}

pr_revision=$(open_pr_revision)
if [ -z "$pr_revision" ]; then
  exit 0
fi

# Extract GitHub repo URLs from added lines in the diff
diff=$(gh pr diff "$PR_NUMBER" --repo "$REPO")
urls=$(grep -E '^\+.*github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' <<< "$diff" \
  | grep -oE 'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' \
  | sed 's:/*$::' \
  | sort -u || true)

if [ -z "$urls" ]; then
  gh pr comment "$PR_NUMBER" --repo "$REPO" --body \
    '📊 **Repository Info** (auto-generated)

No new GitHub repository links detected in this PR.

---
*This comment is auto-generated to help reviewers.*' \
    --edit-last 2>/dev/null || \
  gh pr comment "$PR_NUMBER" --repo "$REPO" --body \
    '📊 **Repository Info** (auto-generated)

No new GitHub repository links detected in this PR.

---
*This comment is auto-generated to help reviewers.*'
  exit 0
fi

# Apply the age rule to new primary links in README list entries. Subtract removed
# links so editing or moving an existing entry does not count as a submission.
new_entry_urls=$(awk '
  /^diff --git / { in_readme = ($0 == "diff --git a/README.md b/README.md") }
  in_readme && match($0, /^[+-][-+*][[:blank:]]+(:[[:alnum:]_+-]+:[[:blank:]]+)*\[[^]]+\]\(https:\/\/github\.com\/[[:alnum:]-]+\/[[:alnum:]_.-]+[\/#?)]/) {
    url = substr($0, 1, RLENGTH - 1)
    sub(/^.*\]\(/, "", url)
    url = tolower(url)
    if (substr($0, 1, 1) == "+") added[url] = 1
    else removed[url] = 1
  }
  END { for (url in added) if (!(url in removed)) print url }
' <<< "$diff")

comment='📊 **Repository Info** (auto-generated)

'
young_repos=''
now_ts=$(date "+%s")

for url in $urls; do
  owner_repo=$(echo "$url" | sed 's|https://github.com/||')
  owner=$(echo "$owner_repo" | cut -d/ -f1)
  repo_name=$(echo "$owner_repo" | cut -d/ -f2)

  # Fetch repo metadata
  repo_json=$(gh api "repos/$owner_repo" 2>/dev/null || echo "")
  if [ -z "$repo_json" ]; then
    comment+="**[$owner_repo]($url)** — ⚠️ Could not fetch repository info (may not exist or is private)

"
    continue
  fi

  created_at=$(echo "$repo_json" | jq -r '.created_at // empty' | cut -dT -f1)
  pushed_at=$(echo "$repo_json" | jq -r '.pushed_at // empty' | cut -dT -f1)
  stars=$(echo "$repo_json" | jq -r '.stargazers_count // 0')
  license=$(echo "$repo_json" | jq -r '.license.spdx_id // "None detected"')
  archived=$(echo "$repo_json" | jq -r 'if .archived then "⚠️ Yes" else "No" end')
  open_issues=$(echo "$repo_json" | jq -r '.open_issues_count // 0')
  description=$(echo "$repo_json" | jq -r '.description // "No description"' | head -c 200)

  # Fetch contributor count (use Link header to get total)
  contrib_header=$(gh api "repos/$owner_repo/contributors?per_page=1&anon=true" \
    --include 2>/dev/null | head -20 || echo "")
  contrib_count=$(echo "$contrib_header" \
    | grep -i '^link:' \
    | grep -oE 'page=[0-9]+' \
    | tail -1 \
    | cut -d= -f2 || echo "")
  if [ -z "$contrib_count" ]; then
    # No pagination header means 1 page — count items directly
    contrib_count=$(gh api "repos/$owner_repo/contributors?per_page=100&anon=true" \
      --jq 'length' 2>/dev/null || echo "?")
  fi

  # Use GitHub's full creation timestamp for the minimum-age boundary.
  created_display=${created_at:-Unknown}
  created_ts=$(jq -r '.created_at | strings | fromdateiso8601? // empty' <<< "$repo_json")
  if [ -n "$created_ts" ] && (( created_ts <= now_ts )); then
    age_days=$(( (now_ts - created_ts) / 86400 ))
    if [ "$age_days" -lt 30 ]; then
      age_str="$age_days days ago"
    elif [ "$age_days" -lt 365 ]; then
      age_str="$(( age_days / 30 )) months ago"
    else
      age_str="$(( age_days / 365 )) years ago"
    fi
    created_display="$created_at ($age_str)"
    if [ "$age_days" -lt "$minimum_age_days" ] && grep -Fxiq -- "$url" <<< "$new_entry_urls"; then
      young_repos+="- [$owner_repo]($url) · created $created_at"$'\n'
    fi
  fi

  comment+="| | [$owner_repo]($url) |
|---|---|
| Description | $description |
| Created | $created_display |
| Last push | $pushed_at |
| Stars | $stars |
| Contributors | $contrib_count |
| License | $license |
| Open issues | $open_issues |
| Archived | $archived |

"
done

if [ -n "$young_repos" ]; then
  comment+="⚠️ New repository submissions must be at least $minimum_age_days days old. The following entries are below that minimum.

$young_repos
"
fi

comment+='---
*This comment is auto-generated to help reviewers.*'

# Post or update sticky comment
gh pr comment "$PR_NUMBER" --repo "$REPO" --body "$comment" --edit-last 2>/dev/null || \
  gh pr comment "$PR_NUMBER" --repo "$REPO" --body "$comment"

if [ -n "$young_repos" ]; then
  current_revision=$(open_pr_revision)
  if [ "$current_revision" = "$pr_revision" ]; then
    gh pr close "$PR_NUMBER" --repo "$REPO"
  else
    echo "Skipping automatic closure because the pull request changed during the age check."
  fi
fi
