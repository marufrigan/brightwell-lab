# Chapter 17 cheat sheet: From Recon to Report

Nothing here touches the target. These commands work on the files you have already collected.

| Command | What it does |
|---|---|
| `column -s, -t <file.csv>` | Show a CSV file as a table |
| `tail -n +2 <file>` | Everything except the first (header) line |
| `cut -d, -f2,4 \| sort \| uniq -c` | Count each combination of two columns |
| `awk -F, '$4 == "Open"' <file>` | Keep lines whose fourth field is Open |
| `sort -t, -k3,3nr` | Sort by the third field, highest number first |
| `xsltproc <scan.xml> -o <file.html>` | Turn Nmap's XML into a web page |
| `pandoc <in.md> -o <out.docx>` | Convert Markdown to Word |
| `sha256sum <files> > SHA256SUMS` | Record a fingerprint for each file |
| `sha256sum -c --quiet SHA256SUMS` | Check every file against the list |
| `gpg --symmetric --cipher-algo AES256 <file>` | Encrypt a file with a passphrase |

The report template and findings register are in [`../lab/report/`](../lab/report/). Pandoc's manual: <https://pandoc.org/MANUAL.html>.
