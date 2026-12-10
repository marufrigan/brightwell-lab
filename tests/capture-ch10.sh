#!/usr/bin/env bash
# Chapter 10 terminal figures: document metadata with ExifTool. Run as the kali user with the lab running.
# Everything here is passive: four public downloads and a photo, then reading them on your own machine.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/notes" "$WS/docs"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
D=brightwell-logistics.co.uk
# The list the reader saved in Chapter 7 (made here without showing it)
printf '%s\n' "https://www.$D/downloads/Brightwell-Services-Brochure-2026.pdf" \
  "http://old.$D/docs/Driver-Handbook-2016.pdf" "http://old.$D/docs/IT-Induction-Guide.docx" \
  "http://old.$D/docs/haulage-rates-2019.xlsx" > "$WS/notes/documents.txt"

# 10.4 Step 1: download the documents
fig fig10-1
run "$WS" "cat notes/documents.txt"
run "$WS" "wget -nv -i notes/documents.txt -P docs"
run "$WS" "file docs/*"

# 10.5 Step 2: read one document
fig fig10-2
run "$WS" "exiftool --System:all docs/Brightwell-Services-Brochure-2026.pdf"

# 10.6 Step 3: the Word document
fig fig10-3
run "$WS" "exiftool --System:all docs/IT-Induction-Guide.docx"

# 10.7 Step 4: all four at once
fig fig10-4
run "$WS" "exiftool -T -FileName -Author -Creator -LastModifiedBy docs/* | column -t -s \$'\\t' | tee notes/doc-people.txt"

# 10.8 Step 5: sheet names in the spreadsheet
fig fig10-5
run "$WS" "exiftool -TitlesOfParts -AppVersion docs/haulage-rates-2019.xlsx"

# 10.9 Step 6: search every file for internal names
fig fig10-6
run "$WS" "exiftool docs/* | grep -iE '^=====|bwl-'"

# 10.10 Photos remember too
fig fig10-7
run "$WS" "curl -s https://www.$D/careers.html | grep -o 'src=\"[^\"]*\"'"
run "$WS" "wget -nv -P docs https://www.$D/assets/wakefield-depot.jpg"
run "$WS" "exiftool -Make -Model -DateTimeOriginal -GPSPosition docs/wakefield-depot.jpg"
run "$WS" "exiftool -c '%.6f' -GPSPosition docs/wakefield-depot.jpg"
fig fig10-8
run "$WS" "exiftool -all= -o docs/clean.jpg docs/wakefield-depot.jpg"
run "$WS" "exiftool -Model -GPSPosition docs/wakefield-depot.jpg docs/clean.jpg"
