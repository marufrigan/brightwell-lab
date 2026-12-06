#!/usr/bin/env bash
# Chapter 4: DNS - Mapping the Name System
# Start the lab first: sudo ./lab.sh start
cd ~/recon/brightwell

# 4.2 Check your tools
dig -v
host -V

# 4.3 Step 1: ask a simple question
dig brightwell-logistics.co.uk

# 4.4 Step 2: ask for each record type
dig +short NS brightwell-logistics.co.uk
dig +short MX brightwell-logistics.co.uk
dig +short TXT brightwell-logistics.co.uk
dig +short TXT _dmarc.brightwell-logistics.co.uk

# 4.5 Step 3: ask the authoritative server directly
dig @ns1.pennine-cloud.example brightwell-logistics.co.uk SOA +norecurse

# 4.6 Step 4: try a zone transfer on every name server
dig axfr @ns2.pennine-cloud.example brightwell-logistics.co.uk
dig axfr @ns1.pennine-cloud.example brightwell-logistics.co.uk | tee dns/axfr-ns1.txt

# 4.7 Step 5: reverse lookups
host 203.0.113.24
dig -x 198.51.100.10 +short
for i in $(seq 0 31); do host 198.51.100.$i; done | grep pointer

# 4.8 Step 6: DNSRecon
dnsrecon -d brightwell-logistics.co.uk -a 2>&1 | cut -c 33-
