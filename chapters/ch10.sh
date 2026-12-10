#!/usr/bin/env bash
# Chapter 10: Document Metadata (ExifTool)
# Start the lab first: sudo ./lab.sh start
# Everything here is passive: you download public files, as any visitor could, and read them on your own machine.
cd ~/recon/brightwell
mkdir -p notes docs
D=brightwell-logistics.co.uk

# 10.3 Is ExifTool installed? (sudo apt install -y libimage-exiftool-perl libarchive-zip-perl if not)
exiftool -ver

# 10.4 Step 1: download the documents found in Chapter 7
# (notes/documents.txt from Chapter 7; this makes it again if you skipped that step)
[ -s notes/documents.txt ] || printf '%s\n' "https://www.$D/downloads/Brightwell-Services-Brochure-2026.pdf" \
  "http://old.$D/docs/Driver-Handbook-2016.pdf" "http://old.$D/docs/IT-Induction-Guide.docx" \
  "http://old.$D/docs/haulage-rates-2019.xlsx" > notes/documents.txt
cat notes/documents.txt
wget -nv -i notes/documents.txt -P docs
file docs/*

# 10.5 and 10.6 Read one document at a time
exiftool --System:all docs/Brightwell-Services-Brochure-2026.pdf
exiftool --System:all docs/IT-Induction-Guide.docx

# 10.7 All four at once, as a table
exiftool -T -FileName -Author -Creator -LastModifiedBy docs/* | column -t -s $'\t' | tee notes/doc-people.txt

# 10.8 Sheet names in the spreadsheet
exiftool -TitlesOfParts -AppVersion docs/haulage-rates-2019.xlsx

# 10.9 Search every file for internal names
exiftool docs/* | grep -iE '^=====|bwl-'

# 10.10 Photos remember too
curl -s https://www.$D/careers.html | grep -o 'src="[^"]*"'
wget -nv -P docs https://www.$D/assets/wakefield-depot.jpg
exiftool -Make -Model -DateTimeOriginal -GPSPosition docs/wakefield-depot.jpg
exiftool -c '%.6f' -GPSPosition docs/wakefield-depot.jpg
exiftool -all= -o docs/clean.jpg docs/wakefield-depot.jpg
exiftool -Model -GPSPosition docs/wakefield-depot.jpg docs/clean.jpg
