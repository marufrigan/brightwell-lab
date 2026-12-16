# Chapter 16 cheat sheet: Automating Recon

Both. Read every module before you run it: some are active, and API modules send your client's domain to third parties.

| Command | What it does |
|---|---|
| `recon-ng -w <name>` | Start Recon-ng in a workspace (created if new) |
| `marketplace search <text>` | Find modules whose path contains the text |
| `marketplace install <path>` | Install matching modules |
| `keys add <name> <value>` | Store an API key |
| `options set NAMESERVER <ip>` | Use this DNS server |
| `db insert domains` | Add a seed domain |
| `modules load <path>` then `run` | Run one module |
| `db query <SQL>` | Ask the workspace database a question |
| `spiderfoot -s <target> -m <modules> -o tab -H -n` | Scan from the command line |
| `spiderfoot -l 127.0.0.1:5001` | Start the web interface on your own machine |

Official sources: Recon-ng <https://github.com/lanmaster53/recon-ng>, SpiderFoot <https://github.com/smicallef/spiderfoot>.
