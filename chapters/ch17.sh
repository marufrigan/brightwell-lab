#!/usr/bin/env bash
# Chapter 17: From Recon to Report
# Nothing here touches the target. These commands work on the files you collected in Chapters 2 to 16.
# Install if missing: sudo apt install -y pandoc xsltproc
cd ~/recon/brightwell

# 17.3 Step 1: the findings register (copied from the lab repository)
mkdir -p report && cp ~/brightwell-lab/lab/report/* report/
ls report
column -s, -t report/findings.csv

# 17.4 Step 2: count and rank
tail -n +2 report/findings.csv | cut -d, -f2,4 | sort | uniq -c
awk -F, '$4 == "Open"' report/findings.csv | sort -t, -k3,3nr -k1,1 | cut -d, -f1,2,6 | column -s, -t

# 17.8 Step 3: the host appendix from Nmap's XML (Chapter 14)
xsltproc scans/brightwell-2027-01-25.xml -o report/appendix-a-hosts.html
grep -c 'open' report/appendix-a-hosts.html

# 17.9 Step 4: the report as a Word document
pandoc report/brightwell-recon-report.md -o report/brightwell-recon-report.docx
ls report

# 17.10 Step 5: evidence, hashed and encrypted
for d in */; do printf '%4d  %s\n' "$(find "$d" -type f | wc -l)" "$d"; done
find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
wc -l < SHA256SUMS
head -3 SHA256SUMS
sha256sum -c --quiet SHA256SUMS && echo 'All files match'
cd ~
tar czf brightwell-evidence-2027-01-29.tar.gz -C ~/recon brightwell
gpg --symmetric --cipher-algo AES256 brightwell-evidence-2027-01-29.tar.gz
file brightwell-evidence-2027-01-29.tar.gz.gpg
