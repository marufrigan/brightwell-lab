# Chapter 13 cheat sheet: Email Security

Passive DNS lookups, plus swaks, which talks to the mail server itself. It hangs up before any email is sent, but use it only with written permission.

| Command | What it does |
|---|---|
| `dig +short MX <domain>` | Which server receives the domain's email |
| `dig +short TXT <domain> \| grep spf1` | The SPF record: who may send as the domain |
| `dig +short TXT <included domain>` | Follow an `include:` in an SPF record |
| `dig +short TXT <selector>._domainkey.<domain>` | A DKIM key, if you know or guess the selector |
| `dig +short TXT _dmarc.<domain>` | The DMARC policy and report address |
| `pipx install checkdmarc` | Install checkdmarc |
| `checkdmarc <domain> -o <file>.json` | Check every email record at once and save the results |
| `jq -r '.. \| (.warnings? // empty)[], (.error? // empty)' <file>.json` | Every warning and error from checkdmarc |
| `swaks --to <address> --from <you> --server <mx> --quit-after RCPT` | Does a mailbox exist? Hangs up before any email is sent |
| `swaks --to "$(paste -sd, <list>)" ... --quit-after RCPT \| grep -A1 'RCPT TO'` | Check a whole list of addresses in one conversation |
