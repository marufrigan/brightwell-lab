#!/usr/bin/env bash
# Chapter 12 terminal figures: cloud names in DNS and web pages, S3 bucket checks with curl, cloud_enum
# and the AWS CLI without a key. Run as the kali user with the lab running, after capture-ch11.sh
# (Step 9 reads the .env file from the Chapter 11 clone).
# Everything here reads only what the cloud provider shows to any visitor without a key. The one
# keyed command (aws sts get-caller-identity) is the "who am I" check the client allowed in writing.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/cloud"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
D=brightwell-logistics.co.uk
NS="--no-sign-request --region eu-west-2"
# cloud_enum redraws a progress line with carriage returns; keep what the screen shows at the end.
# No faketime here: a frozen clock stops cloud_enum's DNS timeouts from ever running out.
CLEAN="tr '\\r' '\\n' | grep -vE 'complete\\.\\.\\.\$|^ +\$'"

fig fig12-0
run "$WS" "aws --version"
run "$WS" "cloud_enum -h | head -3"

# 12.4 Step 1: cloud services in the DNS records you already have
fig fig12-1
run "$WS" "dig +short MX $D"
run "$WS" "dig +short CNAME autodiscover.$D"
run "$WS" "dig +short TXT $D"

# 12.5 Step 2: cloud addresses in the website's pages
fig fig12-2
run "$WS" "curl -s https://www.$D/track.html | grep -oE '[a-z0-9.-]+\\.amazonaws\\.com' | sort -u"
run "$WS" "dig +noall +answer brightwell-assets.s3.eu-west-2.amazonaws.com"

# 12.6 Step 3: ask S3 about a bucket name
fig fig12-3
run "$WS" "curl -s https://brightwell-logistics.s3.amazonaws.com/" "curl -s https://brightwell-logistics.s3.amazonaws.com/; echo"
run "$WS" "curl -s https://brightwell-track-backups.s3.amazonaws.com/" "curl -s https://brightwell-track-backups.s3.amazonaws.com/; echo"
run "$WS" "curl -sI https://brightwell-track-backups.s3.amazonaws.com/ | grep -i region"

# 12.7 Step 4: guess bucket names with cloud_enum
fig fig12-4
run "$WS" "cloud_enum -k brightwell -k brightwell-track --disable-azure --disable-gcp -ns 192.0.2.53 -l cloud/aws.txt" \
  "timeout 900 cloud_enum -k brightwell -k brightwell-track --disable-azure --disable-gcp -ns 192.0.2.53 -l cloud/aws.txt 2>&1 | $CLEAN"
fig fig12-4b
run "$WS" "cat cloud/aws.txt"

# 12.8 Step 5: look inside an open bucket without downloading
fig fig12-5
run "$WS" "aws s3 ls s3://brightwell-track-dev $NS"
run "$WS" "aws s3 ls s3://brightwell-track-backups $NS"
fig fig12-6
run "$WS" "aws s3 ls s3://brightwell-track-dev --recursive --human-readable --summarize $NS"

# 12.9 Step 6: confirm whose bucket it is
fig fig12-7
run "$WS" "aws s3 cp s3://brightwell-track-dev/README.txt - $NS"
fig fig12-8
run "$WS" "curl -sI https://brightwell-track-dev.s3.amazonaws.com/ | grep -iE '^(HTTP|x-amz-bucket-region)'"
run "$WS" "curl -sI https://brightwell-backup.s3.amazonaws.com/ | grep -iE '^(HTTP|x-amz-bucket-region)'"

# 12.10 Step 7: Azure and Google, same idea
fig fig12-9
run "$WS" "cloud_enum -k brightwelllogistics -qs --disable-aws -ns 192.0.2.53" \
  "timeout 600 cloud_enum -k brightwelllogistics -qs --disable-aws -ns 192.0.2.53 2>&1 | $CLEAN"

# 12.11 Scope box: the "who am I" check on the old key, with the client's written permission
fig fig12-10
run "$WS" "export \$(git -C code/bw-deploy-scripts show 790b898^:.env | grep '^AWS_' | xargs)" "true"
run "$WS" "aws sts get-caller-identity --region eu-west-2" \
  "export \$(git -C code/bw-deploy-scripts show 790b898^:.env | grep '^AWS_' | xargs); aws sts get-caller-identity --region eu-west-2"
run "$WS" "unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION" "true"

# For the author only: the raw cloud_enum output, colours and progress lines included
fig fig12-x
run "$WS" "timeout 60 cloud_enum -k brightwell-track-dev -qs --disable-azure --disable-gcp -ns 192.0.2.53 | od -c | head -40"
