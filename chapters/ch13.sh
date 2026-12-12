#!/usr/bin/env bash
# Chapter 13: Email Security (dig, checkdmarc and swaks)
# Start the lab first: sudo ./lab.sh start
# While the lab runs, Brightwell's DNS records and its Microsoft 365 mail server (192.0.2.25) answer
# from the lab, so these commands give the book's results. The commands are the same on the real internet.
# Steps 1 to 5 only read public DNS records. Step 7 talks to the mail server but stops before any
# email is sent (--quit-after RCPT). Never send a test email, spoofed or not, without written permission.
cd ~/recon/brightwell
mkdir -p email

# Install the tools once
pipx install checkdmarc
sudo apt install -y swaks
checkdmarc --version
swaks --version | head -1

D=brightwell-logistics.co.uk
MX=brightwelllogistics-co-uk.mail.protection.outlook.com

# 13.4 Step 1: who takes Brightwell's mail?
dig +short MX $D
dig +short $MX

# 13.5 Step 2: SPF, who may send as Brightwell
dig +short TXT $D | grep spf1
dig +short TXT spf.protection.outlook.com

# 13.6 Step 3: DKIM, is Brightwell's mail signed?
for s in selector1 selector2 google default k1 s1; do echo "$s: $(dig +short TXT $s._domainkey.$D)"; done
grep -c _domainkey dns/axfr-ns1.txt

# 13.7 Step 4: DMARC, what happens to fakes?
dig +short TXT _dmarc.$D
dig +short TXT _dmarc.dev.$D

# 13.8 Step 5: everything at once with checkdmarc
checkdmarc $D -o email/checkdmarc.json
jq '{spf: .spf.record, spf_all: .spf.parsed.all, spf_lookups: .spf.dns_lookups, dmarc_p: .dmarc.tags.p.value, dmarc_sp: .dmarc.tags.sp.value, mta_sts: .mta_sts.valid, tls_reports: .smtp_tls_reporting.valid, bimi: .bimi.valid}' email/checkdmarc.json
jq -r '.. | (.warnings? // empty)[], (.error? // empty)' email/checkdmarc.json

# 13.10 Step 7: check addresses WITHOUT sending an email. --quit-after RCPT hangs up before DATA.
swaks --to helen.marsh@$D --from sam.okafor@northgate-security.example --server $MX --quit-after RCPT
swaks --to "$(paste -sd, people/emails-all.txt),no.such.person@$D" --from sam.okafor@northgate-security.example --server $MX --quit-after RCPT | grep -A1 'RCPT TO' | cut -c 1-72
