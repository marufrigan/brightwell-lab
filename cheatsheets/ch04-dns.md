# Chapter 4 cheat sheet: DNS: Mapping the Name System

Mostly passive. A zone transfer (`dig axfr`) asks the target's own name servers: do it only inside the scope.

| Command | What it does |
|---|---|
| `dig example.co.uk` | Full answer for the A record |
| `dig +short MX example.co.uk` | Just the answers, for one record type |
| `dig @ns1.example.net example.co.uk SOA +norecurse` | Ask an authoritative server directly |
| `dig axfr @ns1.example.net example.co.uk` | Attempt a zone transfer |
| `dig -x 198.51.100.10 +short` | Reverse lookup |
| `host 203.0.113.24` | Quick reverse (or forward) lookup |
| `for i in $(seq 0 31); do host 198.51.100.$i; done \| grep pointer` | Reverse sweep of a small range |
| `dnsrecon -d example.co.uk -a 2>&1 \| cut -c 33-` | Standard checks plus zone transfers, without timestamps |
