# Chapter 10 cheat sheet: Document Metadata

Passive once the files are downloaded. Keep copies of client documents with the engagement evidence.

| Command | What it does |
|---|---|
| `wget -nv -i list.txt -P docs` | Download every address in a file into `docs` |
| `file docs/*` | What kind of file each one really is |
| `exiftool <file>` | All the metadata in a file |
| `exiftool --System:all <file>` | The same, without the details of your own copy |
| `exiftool -Author -Creator -LastModifiedBy <files>` | Only the fields you name |
| `exiftool -T -FileName -Author <files> \| column -t -s $'\t'` | One line per file, as a table |
| `exiftool -csv <fields> <files> > out.csv` | The same, as a CSV file |
| `exiftool -TitlesOfParts <file.xlsx>` | Every sheet name, hidden sheets included |
| `exiftool <files> \| grep -iE '^=====\|<word>'` | Search all fields of all files for a word |
| `exiftool -c '%.6f' -GPSPosition <photo>` | A photo's position as decimal numbers |
| `exiftool -all= -o clean.jpg <photo>` | A copy of a photo with the metadata removed |
| `sha256sum docs/*` | A fingerprint of each downloaded file |
