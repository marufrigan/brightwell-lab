#!/usr/bin/env bash
# Chapter 8 terminal figures. Run as the kali user. Needs no running lab and no Shodan or
# Censys account: every command works on the saved data files in lab/data/internet-scans.
set -u
export PATH="$HOME/.local/bin:$PATH"
LAB="$HOME/brightwell-lab"; WS="$HOME/recon/brightwell"; mkdir -p "$WS/scans"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
S=scans/shodan-brightwell.json.gz
C=scans/censys-brightwell.json

# 8.3 Install the Shodan command-line tool
fig fig8-1
CLEAN="sed -e 's/ *✨ 🌟 ✨//' -e 's/⚠️ *//'"
run "~" "pipx install shodan" "pipx install shodan 2>&1 | $CLEAN"
run "~" "shodan version"
run "~" "pipx inject shodan 'setuptools<80'" "pipx inject shodan 'setuptools<80' 2>&1 | $CLEAN"
run "~" "shodan version"

# 8.5 The saved files
fig fig8-2
run "$WS" "cp ~/brightwell-lab/lab/data/internet-scans/*brightwell* scans/" "faketime '2027-01-15 09:41:12' cp $LAB/lab/data/internet-scans/*brightwell* scans/"
run "$WS" "ls -l scans/*brightwell*"
run "$WS" "zcat $S | wc -l"
fig fig8-3
run "$WS" "zcat $S | head -1 | jq '{ip_str, port, transport, product, hostnames, org, timestamp}'"

# 8.6 Step 1: every service
fig fig8-4
run "$WS" "shodan parse --fields ip_str,port,product,version,timestamp $S"

# 8.7 Step 2: the old Exchange server
fig fig8-5
run "$WS" "shodan parse --fields ip_str,port,product,timestamp --filters ip_str:198.51.100.25 $S"
run "$WS" "zcat $S | jq -r 'select(.port == 25) | .data' | head -2"

# 8.8 Step 3: the VPN certificates
fig fig8-6
run "$WS" "shodan parse --fields ip_str,port,ssl.cert.subject.CN,ssl.cert.issuer.O --filters port:10443 $S"

# 8.9 Step 4: an address with no name
fig fig8-7
run "$WS" "zcat $S | jq -r 'select(.port == 3389) | .ip_str, .timestamp, .data'"

# 8.10 Step 5: the vulns field
fig fig8-8
run "$WS" "zcat $S | jq -r 'select(.vulns) | \"\\(.ip_str):\\(.port)  \\(.product) \\(.version)  \\(.vulns | keys | join(\" \"))\"'"

# 8.11 Step 6: a spreadsheet for the report
fig fig8-9
run "$WS" "shodan convert --fields ip_str,port,product,version,timestamp $S csv"
run "$WS" "head -5 scans/shodan-brightwell.csv"

# 8.13 Censys
fig fig8-10
run "$WS" "jq length $C"
run "$WS" "jq -r '.[] | .ip as \$ip | .services[] | [\$ip, .port, .protocol, .scan_time] | @tsv' $C"
fig fig8-11
run "$WS" "jq '.[] | select(.ip == \"198.51.100.30\") | {ip, network: .whois.network.handle, software: [.services[].software[] | \"\\(.vendor) \\(.product) \\(.version // \"\")\"]}' $C"

# 8.14 Compare the two
fig fig8-12
run "$WS" "zcat $S | jq -r '\"\\(.ip_str):\\(.port)\"' | sort -u > scans/shodan-ports.txt"
run "$WS" "jq -r '.[] | .ip as \$ip | .services[] | \"\\(\$ip):\\(.port)\"' $C | sort -u > scans/censys-ports.txt"
run "$WS" "comm -3 scans/shodan-ports.txt scans/censys-ports.txt"
run "$WS" "sort -u scans/shodan-ports.txt scans/censys-ports.txt | wc -l"
