#!/usr/bin/env bash
# Chapter 5: Certificate Transparency
# Start the lab first: sudo ./lab.sh start
# Step 5 uses dns/axfr-ns1.txt, saved in Chapter 4.
cd ~/recon/brightwell

# 5.4 Step 1: search crt.sh in a web browser
#   https://crt.sh/?q=%25.brightwell-logistics.co.uk

# 5.5 Step 2: download the results as JSON
curl -s "https://crt.sh/?q=%25.brightwell-logistics.co.uk&output=json" -o subdomains/ct.json
wc -c subdomains/ct.json
head -c 400 subdomains/ct.json; echo

# 5.6 Step 3: read one entry
jq length subdomains/ct.json
jq '.[0]' subdomains/ct.json

# 5.7 Step 4: list every name
jq -r '.[].name_value' subdomains/ct.json | sort -u

# 5.8 Step 5: compare with DNS
jq -r '.[].name_value' subdomains/ct.json | sed 's/^\*\.//' | sort -u > subdomains/ct-names.txt
wc -l subdomains/ct-names.txt
awk '$4 == "A" || $4 == "CNAME" {print $1}' dns/axfr-ns1.txt | sed 's/\.$//' | sort -u > subdomains/dns-names.txt
comm -13 subdomains/dns-names.txt subdomains/ct-names.txt | tee subdomains/ct-only.txt

# 5.9 Step 6: do the new names exist?
for n in $(cat subdomains/ct-only.txt); do host $n; done

# 5.10 Step 7: read the history
jq -r '.[] | [.not_before[:10], .not_after[:10], .common_name] | @tsv' subdomains/ct.json | sort -u
jq -r '.[].issuer_name' subdomains/ct.json | sed 's/.*CN=//' | sort | uniq -c | sort -rn

# 5.11 Step 8: only the certificates in use today
curl -s "https://crt.sh/?q=%25.brightwell-logistics.co.uk&output=json&exclude=expired&deduplicate=Y" | jq -r '.[].common_name' | sort
