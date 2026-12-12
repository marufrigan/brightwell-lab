#!/usr/bin/env bash
# Chapter 13 terminal figures: MX, SPF, DKIM and DMARC records with dig, checkdmarc, and address
# checks with swaks that stop before any email is sent (--quit-after RCPT).
# Run as the kali user with the lab running, after capture-ch4.sh (Step 3 reads dns/axfr-ns1.txt)
# and capture-ch9.sh (Step 7 reads people/emails-all.txt).
set -u
export PATH="$HOME/.local/bin:$PATH"
WS="$HOME/recon/brightwell"; mkdir -p "$WS/email"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
D=brightwell-logistics.co.uk
MX=brightwelllogistics-co-uk.mail.protection.outlook.com
FROM=sam.okafor@northgate-security.example
# pipx draws progress with carriage returns; keep only what the screen shows at the end.
CLEAN="tr '\\r' '\\n' | grep -vE '^ *\$|creating virtual environment|installing checkdmarc|determining package name'"
# swaks says EHLO with the machine's name. On Kali that is "kali"; the CI container has a random one.
EHLO="sed -E 's/^ -> EHLO .*/ -> EHLO kali/'"

fig fig13-0
run "~" "pipx install checkdmarc" "pipx install checkdmarc 2>&1 | $CLEAN"
run "~" "checkdmarc --version"
run "~" "swaks --version | head -1"

# 13.4 Step 1: who takes Brightwell's mail?
fig fig13-1
run "$WS" "dig +short MX $D"
run "$WS" "dig +short $MX"

# 13.5 Step 2: SPF, who may send as Brightwell
fig fig13-2
run "$WS" "dig +short TXT $D | grep spf1"
run "$WS" "dig +short TXT spf.protection.outlook.com"

# 13.6 Step 3: DKIM, is Brightwell's mail signed?
fig fig13-3
run "$WS" "for s in selector1 selector2 google default k1 s1; do echo \"\$s: \$(dig +short TXT \$s._domainkey.$D)\"; done"
run "$WS" "grep -c _domainkey dns/axfr-ns1.txt"

# 13.7 Step 4: DMARC, what happens to fakes?
fig fig13-4
run "$WS" "dig +short TXT _dmarc.$D"
run "$WS" "dig +short TXT _dmarc.dev.$D"

# 13.8 Step 5: everything at once with checkdmarc
fig fig13-5
run "$WS" "checkdmarc $D -o email/checkdmarc.json"
run "$WS" "jq '{spf: .spf.record, spf_all: .spf.parsed.all, spf_lookups: .spf.dns_lookups, dmarc_p: .dmarc.tags.p.value, dmarc_sp: .dmarc.tags.sp.value, mta_sts: .mta_sts.valid, tls_reports: .smtp_tls_reporting.valid, bimi: .bimi.valid}' email/checkdmarc.json"
fig fig13-6
run "$WS" "jq -r '.. | (.warnings? // empty)[], (.error? // empty)' email/checkdmarc.json"

# 13.10 Step 7: check addresses without sending an email
fig fig13-7
run "$WS" "swaks --to helen.marsh@$D --from $FROM --server $MX --quit-after RCPT" \
  "swaks --to helen.marsh@$D --from $FROM --server $MX --quit-after RCPT 2>&1 | $EHLO"
fig fig13-8
run "$WS" "swaks --to \"\$(paste -sd, people/emails-all.txt),no.such.person@$D\" --from $FROM --server $MX --quit-after RCPT | grep -A1 'RCPT TO' | cut -c 1-72"

# For the author only: full checkdmarc output, swaks with STARTTLS
fig fig13-x
run "$WS" "cat email/checkdmarc.json"
run "$WS" "swaks --to helen.marsh@$D --from $FROM --server $MX --tls --quit-after RCPT" \
  "swaks --to helen.marsh@$D --from $FROM --server $MX --tls --quit-after RCPT 2>&1 | $EHLO"
run "$WS" "cat people/emails-all.txt"
