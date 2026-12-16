# Chapter 14 cheat sheet: Host Discovery and Port Scanning

Active: these commands send packets to the target. Use them only with written permission, inside the testing window.

| Command | What it does |
|---|---|
| `sudo nmap -sn <range>` | Host discovery only: which addresses answer |
| `sudo nmap -sn <range> -oG - \| awk '/Up$/{print $2}'` | Just the live addresses, one per line |
| `sudo nmap <target>` | SYN scan of the 1,000 most common ports |
| `sudo nmap -iL <file>` | Read targets from a file |
| `sudo nmap -p- -T4 <target>` | Every port, 1 to 65,535, with faster timing |
| `sudo nmap -p 22,80,443 <target>` | Only the ports you name |
| `sudo nmap -sV --open -p <ports> <target>` | Product and version on each open port |
| `sudo nmap -sC -p <ports> <target>` | Run the default scripts |
| `sudo nmap ... -oA <name>` | Save as .nmap, .gnmap and .xml |
| `zenmap -f <name>.xml` | Open saved results in Zenmap |
