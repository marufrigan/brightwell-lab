#!/usr/bin/env bash
# Chapter 8: Internet-Wide Search Engines (Shodan and Censys)
# Everything in this chapter is passive: you read what Shodan and Censys have already
# collected. The lab does not need to be running for sections 8.3 to 8.14.
cd ~/recon/brightwell
mkdir -p scans

# 8.3 Install the Shodan command-line tool
pipx install shodan
shodan version
# If shodan version fails with "No module named 'pkg_resources'":
pipx inject shodan 'setuptools<80'
shodan version

# 8.4 The real commands (need an account and an API key; see the book for which are paid)
#   shodan init YOUR_API_KEY
#   shodan info
#   shodan host 198.51.100.25
#   shodan count net:198.51.100.0/27,198.51.100.64/28
#   shodan search --fields ip_str,port,product net:198.51.100.0/27,198.51.100.64/28
#   shodan download scans/shodan-brightwell net:198.51.100.0/27,198.51.100.64/28

# 8.5 The saved files
cp ~/brightwell-lab/lab/data/internet-scans/*brightwell* scans/
ls -l scans/*brightwell*
zcat scans/shodan-brightwell.json.gz | wc -l
zcat scans/shodan-brightwell.json.gz | head -1 | jq '{ip_str, port, transport, product, hostnames, org, timestamp}'

# 8.6 Step 1: every service
shodan parse --fields ip_str,port,product,version,timestamp scans/shodan-brightwell.json.gz

# 8.7 Step 2: the old Exchange server
shodan parse --fields ip_str,port,product,timestamp --filters ip_str:198.51.100.25 scans/shodan-brightwell.json.gz
zcat scans/shodan-brightwell.json.gz | jq -r 'select(.port == 25) | .data' | head -2

# 8.8 Step 3: the VPN certificates
shodan parse --fields ip_str,port,ssl.cert.subject.CN,ssl.cert.issuer.O --filters port:10443 scans/shodan-brightwell.json.gz

# 8.9 Step 4: an address with no name
zcat scans/shodan-brightwell.json.gz | jq -r 'select(.port == 3389) | .ip_str, .timestamp, .data'

# 8.10 Step 5: the vulns field
zcat scans/shodan-brightwell.json.gz | jq -r 'select(.vulns) | "\(.ip_str):\(.port)  \(.product) \(.version)  \(.vulns | keys | join(" "))"'

# 8.11 Step 6: a spreadsheet for the report
shodan convert --fields ip_str,port,product,version,timestamp scans/shodan-brightwell.json.gz csv
head -5 scans/shodan-brightwell.csv

# 8.13 Censys (real commands: censys auth login, censys view 198.51.100.25)
jq length scans/censys-brightwell.json
jq -r '.[] | .ip as $ip | .services[] | [$ip, .port, .protocol, .scan_time] | @tsv' scans/censys-brightwell.json
jq '.[] | select(.ip == "198.51.100.30") | {ip, network: .whois.network.handle, software: [.services[].software[] | "\(.vendor) \(.product) \(.version // "")"]}' scans/censys-brightwell.json

# 8.14 Compare the two
zcat scans/shodan-brightwell.json.gz | jq -r '"\(.ip_str):\(.port)"' | sort -u > scans/shodan-ports.txt
jq -r '.[] | .ip as $ip | .services[] | "\($ip):\(.port)"' scans/censys-brightwell.json | sort -u > scans/censys-ports.txt
comm -3 scans/shodan-ports.txt scans/censys-ports.txt
sort -u scans/shodan-ports.txt scans/censys-ports.txt | wc -l

# 8.15 On the real internet (no account needed)
curl -s https://internetdb.shodan.io/185.199.108.153 | jq
# Your own home address: open https://www.shodan.io/host/YOUR.IP.ADDRESS in a browser, or
curl -s https://internetdb.shodan.io/$(curl -s https://api.ipify.org) | jq
