#!/usr/bin/env bash
# Chapter 12: Cloud Footprint (DNS, curl, cloud_enum and the AWS CLI)
# Start the lab first: sudo ./lab.sh start
# While the lab runs, Amazon S3, Azure Storage and Google Cloud names answer from the lab (192.0.2.90),
# so these commands give the book's results. The commands are the same on the real internet.
# Passive: you ask the cloud provider only what it tells any visitor without a key, and you list
# files without downloading them. Never upload, change or delete anything in a bucket.
cd ~/recon/brightwell
mkdir -p cloud

# Install the tools once: sudo apt install -y cloud-enum awscli
aws --version
cloud_enum -h | head -3

# 12.4 Step 1: cloud services in the DNS records you already have
dig +short MX brightwell-logistics.co.uk
dig +short CNAME autodiscover.brightwell-logistics.co.uk
dig +short TXT brightwell-logistics.co.uk

# 12.5 Step 2: cloud addresses in the website's pages
curl -s https://www.brightwell-logistics.co.uk/track.html | grep -oE '[a-z0-9.-]+\.amazonaws\.com' | sort -u
dig +noall +answer brightwell-assets.s3.eu-west-2.amazonaws.com

# 12.6 Step 3: ask S3 about a bucket name: 404 NoSuchBucket, 403 AccessDenied or a listing
curl -s https://brightwell-logistics.s3.amazonaws.com/
curl -s https://brightwell-track-backups.s3.amazonaws.com/
curl -sI https://brightwell-track-backups.s3.amazonaws.com/ | grep -i region

# 12.7 Step 4: guess bucket names from the company's naming style
cloud_enum -k brightwell -k brightwell-track --disable-azure --disable-gcp -ns 192.0.2.53 -l cloud/aws.txt
cat cloud/aws.txt

# 12.8 Step 5: list an open bucket without downloading anything
aws s3 ls s3://brightwell-track-dev --no-sign-request --region eu-west-2
aws s3 ls s3://brightwell-track-backups --no-sign-request --region eu-west-2
aws s3 ls s3://brightwell-track-dev --recursive --human-readable --summarize --no-sign-request --region eu-west-2

# 12.9 Step 6: whose bucket is it? Read only the README, never the data files
aws s3 cp s3://brightwell-track-dev/README.txt - --no-sign-request --region eu-west-2
curl -sI https://brightwell-track-dev.s3.amazonaws.com/ | grep -iE '^(HTTP|x-amz-bucket-region)'
curl -sI https://brightwell-backup.s3.amazonaws.com/ | grep -iE '^(HTTP|x-amz-bucket-region)'

# 12.10 Step 7: Azure and Google, same idea
cloud_enum -k brightwelllogistics -qs --disable-aws -ns 192.0.2.53

# 12.11 ONLY with the client's written permission: the "who am I" check on the old leaked key.
# In the lab the key is fake and was disabled in Chapter 11, so AWS answers that it is invalid.
# export $(git -C code/bw-deploy-scripts show 790b898^:.env | grep '^AWS_' | xargs)
# aws sts get-caller-identity --region eu-west-2
# unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION
