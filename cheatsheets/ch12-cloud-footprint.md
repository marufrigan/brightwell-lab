# Chapter 12 cheat sheet: Cloud Footprint

Mostly passive. Never download a client's data from an open bucket: record the name and size only.

| Command | What it does |
|---|---|
| `dig +short MX <domain>` and `dig +short CNAME <name>` | Spot cloud services in DNS records |
| `curl -s <page> \| grep -oE '[a-z0-9.-]+\.amazonaws\.com' \| sort -u` | Bucket addresses in a web page |
| `curl -s https://<bucket>.s3.amazonaws.com/` | Does the bucket exist? NoSuchBucket, AccessDenied or a listing |
| `curl -sI https://<bucket>.s3.amazonaws.com/ \| grep -i region` | The bucket's region |
| `cloud_enum -k <word> -k <word> --disable-azure --disable-gcp -l <file>` | Guess S3 bucket names from keywords |
| `cloud_enum -k <word> -qs --disable-aws` | Check one exact name in Azure and Google |
| `aws s3 ls s3://<bucket> --no-sign-request --region <region>` | List an open bucket as a stranger |
| `aws s3 ls s3://<bucket> --recursive --human-readable --summarize --no-sign-request` | Every file, with sizes and a total |
| `aws s3 cp s3://<bucket>/README.txt - --no-sign-request` | Print one small file on the screen, save nothing |
| `aws sts get-caller-identity` | *Who am I?* for a key: only with written permission |
