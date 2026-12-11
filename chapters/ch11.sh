#!/usr/bin/env bash
# Chapter 11: Code and Secret Leaks (code search, git history, TruffleHog)
# Start the lab first: sudo ./lab.sh start
# codehub.example stands in for GitHub. The commands are the ones you would use on GitHub;
# only the address changes (api.github.com and github.com instead).
# Everything here is passive: you read public code, as any visitor could, and search it on your own machine.
# You never use a secret you find. Not to test it, not "just to check".
cd ~/recon/brightwell
mkdir -p code
API=https://api.codehub.example

# 11.3 Are git and TruffleHog installed? (sudo apt install -y git trufflehog if not)
git --version
trufflehog --version

# 11.4 Step 1: Tom's public profile and repositories (no login needed)
curl -s $API/users/tom-riley-dev | jq '{login, name, location, bio, public_repos}'
curl -s $API/users/tom-riley-dev/repos | jq -r '.[] | [.name, .pushed_at[:10], .description] | @tsv'

# 11.5 Step 2: Search the code (code search needs a token; in the lab any token works)
curl -s "$API/search/code?q=brightwell-logistics.co.uk"
export CODEHUB_TOKEN=lab-token
curl -s -H "Authorization: Bearer $CODEHUB_TOKEN" "$API/search/code?q=brightwell-logistics.co.uk" | jq -r '.items[] | [.repository.full_name, .path] | @tsv'

# 11.6 Step 3: Search for secrets in the current files
curl -s -H "Authorization: Bearer $CODEHUB_TOKEN" "$API/search/code?q=AWS_SECRET_ACCESS_KEY+user:tom-riley-dev" | jq -r '.total_count, .items[].path'
curl -s -H "Authorization: Bearer $CODEHUB_TOKEN" "$API/search/code?q=brightwell+filename:.env" | jq .total_count

# 11.7 Step 4: Download the whole repository, history and all
git clone https://codehub.example/tom-riley-dev/bw-deploy-scripts.git code/bw-deploy-scripts
ls -a code/bw-deploy-scripts
cd code/bw-deploy-scripts
git log --oneline

# 11.8 Step 5: Files that were deleted, and what was in them
git log --diff-filter=D --name-only --format='%h %ad %s' --date=short
git show 790b898^:.env

# 11.9 Step 6: Let TruffleHog search every commit (--no-verification: never test the keys)
trufflehog git file://. --no-verification 2>/dev/null
trufflehog git file://. --no-verification --json 2>/dev/null | jq -r '[.DetectorName, .SourceMetadata.Data.Git.commit[:7], .SourceMetadata.Data.Git.file] | @tsv'

# 11.10 Step 7: What TruffleHog does not look for
git log -p | grep -iE '^[+-].*(password|secret)'

# 11.11 Step 8: Who wrote the code, and on which computer
git log --format='%an <%ae>' | sort | uniq -c

# 11.12 The other repositories
cd ~/recon/brightwell
git clone -q https://codehub.example/tom-riley-dev/dotfiles.git code/dotfiles
cat code/dotfiles/.ssh/config
