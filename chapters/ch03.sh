#!/usr/bin/env bash
# Chapter 3: WHOIS and RDAP - Who Owns What
# Start the lab first: sudo ./lab.sh start
cd ~/recon/brightwell

# 3.2 Check your tools
whois --version
curl --version | head -1 | cut -d ' ' -f 1,2
jq --version

# 3.3 Step 1: find the RDAP server for .uk
curl -s https://data.iana.org/rdap/dns.json | jq -r '.services[] | select(.[0][] == "uk") | .[1][]'

# 3.4 Step 2: download the domain record
curl -s https://rdap.nominet.uk/uk/domain/brightwell-logistics.co.uk -o whois/domain.json
jq -r 'keys[]' whois/domain.json

# 3.5 Step 3: pull out what matters
jq -r '.events[] | "\(.eventAction): \(.eventDate)"' whois/domain.json
jq -r '.nameservers[].ldhName' whois/domain.json
jq -r '.entities[] | select(.roles[] == "registrar") | .vcardArray[1][] | select(.[0] == "fn") | .[3]' whois/domain.json

# 3.6 The older way: port 43 WHOIS
whois brightwell-logistics.co.uk

# 3.7 Step 4: who hosts the website?
host www.brightwell-logistics.co.uk
whois 203.0.113.24

# 3.8 Step 5: confirm the head office range
host vpn.brightwell-logistics.co.uk
whois -r 198.51.100.10
curl -s https://rdap.db.ripe.net/ip/198.51.100.10 | jq '{name, handle, type, parentHandle}'

# 3.9 Step 6: every range Brightwell maintains
whois -h whois.ripe.net -- '-r -T inetnum -i mnt-by BRIGHTWELL-MNT'

# 3.10 Step 7: record the evidence
curl -s https://rdap.db.ripe.net/ip/198.51.100.70 | jq -r '.name, .remarks[0].description[0]'
whois -r -T inetnum 198.51.100.70 > whois/wakefield.txt
grep -E 'inetnum|netname|created' whois/wakefield.txt
