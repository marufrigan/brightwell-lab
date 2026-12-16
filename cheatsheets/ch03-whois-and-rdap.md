# Chapter 3 cheat sheet: WHOIS and RDAP: Who Owns What

Passive: these commands ask public registries, not the target.

| Command | What it does |
|---|---|
| `curl -s https://data.iana.org/rdap/dns.json \| jq ...` | Finds the RDAP server for a domain ending |
| `curl -s https://rdap.nominet.uk/uk/domain/NAME -o file.json` | Saves a .uk domain's RDAP record |
| `jq -r '.events[] \| "\(.eventAction): \(.eventDate)"' file.json` | Lists the key dates in a record |
| `jq -r '.nameservers[].ldhName' file.json` | Lists the name servers |
| `curl -s https://rdap.db.ripe.net/ip/ADDRESS \| jq` | RDAP record for an IP address in the RIPE region |
| `whois example.co.uk` | Port 43 WHOIS record for a domain |
| `whois -r 198.51.100.10` | Who manages an IP address, without contact details |
| `whois AS64510` | Details of an Autonomous System |
| `whois -h whois.ripe.net -- '-r -T inetnum -i mnt-by NAME-MNT'` | Every IP range a maintainer looks after |
