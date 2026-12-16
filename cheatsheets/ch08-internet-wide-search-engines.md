# Chapter 8 cheat sheet: Internet-Wide Search Engines

Passive: Shodan and Censys have already scanned the target for you.

| Command | What it does |
|---|---|
| `pipx install shodan` | Install the Shodan command-line tool |
| `shodan host <address>` | Everything Shodan holds about one address (free) |
| `shodan download <file> net:<range>` | Save every result to <file>.json.gz (paid) |
| `shodan parse --fields ip_str,port,product,version,timestamp <file>` | One line per banner, offline |
| `shodan convert --fields ip_str,port,product <file> csv` | Make a spreadsheet |
| `censys view <address>` | Censys's record for one address |
| `censys search 'host.ip: "<range>"'` | Search Censys by range (paid from the command line) |
| `curl -s https://internetdb.shodan.io/<address>` | Free summary from Shodan, no account |
| `jq '.[] \| select(.ip == "<address>") \| .services[].software' censys.json` | What Censys says one address runs |
