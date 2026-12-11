#!/usr/bin/env bash
# Chapter 11 terminal figures: code search, git history and TruffleHog. Run as the kali user with the lab running.
# Everything here is passive: reading public code and its history on your own machine. No secret is ever used.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/code"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
API=https://api.codehub.example
R="$WS/code/bw-deploy-scripts"

# 11.3 Versions
fig fig11-0
run "$WS" "git --version"
run "$WS" "trufflehog --version"

# 11.4 Step 1: profile and repositories
fig fig11-1
run "$WS" "curl -s $API/users/tom-riley-dev | jq '{login, name, location, bio, public_repos}'"
run "$WS" "curl -s $API/users/tom-riley-dev/repos | jq -r '.[] | [.name, .pushed_at[:10], .description] | @tsv'"

# 11.5 Step 2: code search
fig fig11-2
run "$WS" "curl -s \"$API/search/code?q=brightwell-logistics.co.uk\""
fig fig11-3
run "$WS" "export CODEHUB_TOKEN=lab-token" "true"
run "$WS" "curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=brightwell-logistics.co.uk\" | jq -r '.items[] | [.repository.full_name, .path] | @tsv'" \
  "export CODEHUB_TOKEN=lab-token; curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=brightwell-logistics.co.uk\" | jq -r '.items[] | [.repository.full_name, .path] | @tsv'"

# 11.6 Step 3: secrets in the current files
fig fig11-4
run "$WS" "curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=AWS_SECRET_ACCESS_KEY+user:tom-riley-dev\" | jq -r '.total_count, .items[].path'" \
  "export CODEHUB_TOKEN=lab-token; curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=AWS_SECRET_ACCESS_KEY+user:tom-riley-dev\" | jq -r '.total_count, .items[].path'"
run "$WS" "curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=brightwell+filename:.env\" | jq .total_count" \
  "export CODEHUB_TOKEN=lab-token; curl -s -H \"Authorization: Bearer \$CODEHUB_TOKEN\" \"$API/search/code?q=brightwell+filename:.env\" | jq .total_count"

# 11.7 Step 4: clone
fig fig11-5
run "$WS" "git clone https://codehub.example/tom-riley-dev/bw-deploy-scripts.git code/bw-deploy-scripts"
run "$WS" "ls -a code/bw-deploy-scripts"
run "$R" "git log --oneline"

# 11.8 Step 5: deleted files
fig fig11-6
run "$R" "git log --diff-filter=D --name-only --format='%h %ad %s' --date=short"
fig fig11-7
run "$R" "git show 790b898^:.env"

# 11.9 Step 6: TruffleHog
fig fig11-8
run "$R" "trufflehog git file://. --no-verification 2>/dev/null"
fig fig11-9
run "$R" "trufflehog git file://. --no-verification --json 2>/dev/null | jq -r '[.DetectorName, .SourceMetadata.Data.Git.commit[:7], .SourceMetadata.Data.Git.file] | @tsv'"

# 11.10 Step 7: what TruffleHog does not look for
fig fig11-10
run "$R" "git log -p | grep -iE '^[+-].*(password|secret)'"

# 11.11 Step 8: who and where
fig fig11-11
run "$R" "git log --format='%an <%ae>' | sort | uniq -c"

# 11.12 The other repositories
fig fig11-12
run "$WS" "git clone -q https://codehub.example/tom-riley-dev/dotfiles.git code/dotfiles"
run "$WS" "cat code/dotfiles/.ssh/config"

# For the author only (not a figure): TruffleHog's full output, with what it prints to the screen's error stream
fig fig11-x
run "$R" "trufflehog git file://. --no-verification"
