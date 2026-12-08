#!/usr/bin/env bash
# Chapter 7: Search Engine Reconnaissance
# Start the lab first: sudo ./lab.sh start
# Everything in this chapter is passive: you ask a search engine and an archive, never Brightwell.
cd ~/recon/brightwell

# The searches are typed into a browser. In the lab, open https://search.example
# (Firefox will warn about the lab certificate: accept the risk and continue).
#
# 7.4  Step 1:  site:brightwell-logistics.co.uk
# 7.5  Step 2:  site:brightwell-logistics.co.uk -site:www.brightwell-logistics.co.uk
# 7.6  Step 3:  intitle:"index of" site:brightwell-logistics.co.uk
# 7.7  Step 4:  site:brightwell-logistics.co.uk (filetype:pdf OR filetype:docx OR filetype:xlsx)
# 7.8  Step 5:  site:brightwell-logistics.co.uk (password OR username OR "internal use only")
# 7.9  Step 6:  site:www.brightwell-logistics.co.uk inurl:staff
# 7.10 Step 7:  "brightwell-logistics.co.uk" -site:brightwell-logistics.co.uk

# 7.9 Step 6: robots.txt and the sitemap
curl -s https://www.brightwell-logistics.co.uk/robots.txt
curl -s https://www.brightwell-logistics.co.uk/sitemap.xml | grep -o '<loc>[^<]*' | cut -d '>' -f 2

# 7.11 Step 8: the Wayback Machine
curl -s "https://web.archive.org/cdx/search/cdx?url=brightwell-logistics.co.uk&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey" | tee web/wayback.txt
grep -E '/(staff|old-portal|backup)/' web/wayback.txt
curl -s "https://web.archive.org/cdx/search/cdx?url=www.brightwell-logistics.co.uk/backup/&matchType=prefix&fl=timestamp,original,mimetype,statuscode,length"

# 7.13 On the real internet (stop the lab first: sudo ./lab.sh stop)
# Search Google or Bing for: site:brightwell-logistics.co.uk
curl -s https://www.brightwell-logistics.co.uk/robots.txt
curl -s https://www.brightwell-logistics.co.uk/sitemap.xml | grep -o '<loc>[^<]*' | cut -d '>' -f 2
curl -s "https://web.archive.org/cdx/search/cdx?url=brightwell-logistics.co.uk&matchType=domain&fl=timestamp,original,statuscode&collapse=urlkey" | tee web/real-wayback.txt
