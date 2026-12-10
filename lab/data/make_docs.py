#!/usr/bin/env python3
"""Build the Chapter 10 files: three old Brightwell documents and one photo, each with the
metadata (author, software, dates, internal paths) a real company's files tend to carry.
Fictional data for the lab only. The output is committed, so readers do not need to run this.

    python3 lab/data/make_docs.py      (needs reportlab, pikepdf, python-docx, openpyxl, Pillow, exiftool)
"""
import io, os, subprocess, zipfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "web", "old-docs")
ASSETS = os.path.join(HERE, "..", "web", "www", "assets")
LAB = "Brightwell Lab: fictional company, practice file for the book Reconnaissance."
ZIPTIME = (1980, 1, 1, 0, 0, 0)          # Office writes this date on every part of a .docx/.xlsx


def rezip(path, replace):
    """Rewrite an Office file: [Content_Types].xml first, Office's zip dates, some parts replaced."""
    with zipfile.ZipFile(path) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    if "docProps/thumbnail.jpeg" in parts:                  # python-docx adds a preview picture; Word does not
        del parts["docProps/thumbnail.jpeg"]
        import re
        parts["_rels/.rels"] = re.sub(rb'<Relationship [^>]*thumbnail\.jpeg"/>', b"", parts["_rels/.rels"])
    parts.update({k: v.encode() for k, v in replace.items()})
    names = ["[Content_Types].xml"] + sorted(n for n in parts if n != "[Content_Types].xml")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            zi = zipfile.ZipInfo(n, ZIPTIME); zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, parts[n])


def core(creator, modified_by, created, modified, title="", revision=None, category=""):
    rev = f"<cp:revision>{revision}</cp:revision>" if revision else ""
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            + (f"<dc:title>{title}</dc:title>" if title else "")
            + f"<dc:creator>{creator}</dc:creator><cp:lastModifiedBy>{modified_by}</cp:lastModifiedBy>{rev}"
            + (f"<cp:category>{category}</cp:category>" if category else "")
            + f'<dcterms:created xsi:type="dcterms:W3CDTF">{created}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{modified}</dcterms:modified></cp:coreProperties>')


def driver_handbook():
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    import pikepdf
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, invariant=1)
    pages = [
        ("Brightwell Logistics Ltd", "Driver Handbook", "Issue 3, April 2016", [
            "1. Before you set off: walk round the vehicle and record the daily check.",
            "2. Tachographs: insert your driver card before you move the vehicle.",
            "3. Deliveries: get a signature or a photo for every drop.",
            "4. Who to call: Transport Office, extension 2210. Out of hours: 0113 496 0715.",
            "", LAB]),
        ("Brightwell Logistics Ltd", "Driver Handbook", "Section 5: Fuel cards and security", [
            "Fuel cards stay in the cab. Report a lost card to the Transport Office at once.",
            "Never leave a loaded trailer unattended outside a secure yard.",
            "", LAB]),
    ]
    for head, title, sub, lines in pages:
        c.setFont("Helvetica-Bold", 20); c.drawString(72, 770, head)
        c.setFont("Helvetica-Bold", 16); c.drawString(72, 740, title)
        c.setFont("Helvetica", 12); c.drawString(72, 718, sub)
        y = 680
        for ln in lines:
            c.setFont("Helvetica-Oblique" if ln == LAB else "Helvetica", 10 if ln == LAB else 11)
            c.drawString(72, y, ln); y -= 20
        c.showPage()
    c.save()
    pdf = pikepdf.open(io.BytesIO(buf.getvalue()))
    if "/Metadata" in pdf.Root:
        del pdf.Root.Metadata
    pdf.docinfo = pdf.make_indirect(pikepdf.Dictionary({
        "/Title": pikepdf.String("Driver Handbook 2016"),
        "/Author": pikepdf.String("d.whitaker"),
        "/Creator": pikepdf.String("Microsoft® Word 2013"),
        "/Producer": pikepdf.String("Microsoft® Word 2013"),
        "/CreationDate": pikepdf.String("D:20160405101432+01'00'"),
        "/ModDate": pikepdf.String("D:20160405101432+01'00'"),
    }))
    pdf.save(os.path.join(OUT, "Driver-Handbook-2016.pdf"), static_id=True)


def it_induction():
    import docx
    d = docx.Document()
    d.add_paragraph().add_run("INTERNAL USE ONLY").bold = True
    d.add_heading("IT Induction Guide", 0)
    for t in ["Welcome to Brightwell. Your username is your first name and surname with a full stop between them. "
              "Your first password is given to you by IT on your first morning. Change it when you first log on.",
              "Email: you will have a Microsoft 365 mailbox, firstname.lastname@brightwell-logistics.co.uk.",
              "Working from home: ask IT for VPN access. See the help article on the service desk.",
              "Problems? Call IT on extension 2240.", LAB]:
        d.add_paragraph(t)
    p = os.path.join(OUT, "IT-Induction-Guide.docx")
    d.save(p)
    app = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
           '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
           'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
           '<Template>Brightwell-Internal.dotm</Template><TotalTime>372</TotalTime><Pages>6</Pages>'
           '<Words>1840</Words><Characters>10496</Characters><Application>Microsoft Office Word</Application>'
           '<DocSecurity>0</DocSecurity><Lines>87</Lines><Paragraphs>24</Paragraphs><ScaleCrop>false</ScaleCrop>'
           '<Company>Brightwell Logistics Ltd</Company><LinksUpToDate>false</LinksUpToDate>'
           '<CharactersWithSpaces>12312</CharactersWithSpaces><SharedDoc>false</SharedDoc>'
           '<HyperlinkBase>\\\\BWL-FS01\\IT\\Induction\\</HyperlinkBase><HyperlinksChanged>false</HyperlinksChanged>'
           '<AppVersion>16.0000</AppVersion></Properties>')
    rezip(p, {"docProps/app.xml": app,
              "docProps/core.xml": core("g.cole", "james.hartley", "2018-09-17T08:41:00Z", "2023-02-08T14:22:00Z",
                                        title="IT Induction Guide", revision=14, category="INTERNAL")})


def haulage_rates():
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active; ws.title = "Rates 2019"
    ws.append(["Customer", "Route", "Rate per pallet (GBP)", "Rate per full load (GBP)"])
    for r in [("Harlow & Pike", "Leeds to Doncaster DC", 24.50, 610), ("Harlow & Pike", "Leeds to Hull", 27.00, 655),
              ("Northfield Foods", "Wakefield to Sheffield", 22.75, 580), ("Calder Home Stores", "Leeds to Manchester", 29.25, 720)]:
        ws.append(r)
    ws.append([]); ws.append([LAB])
    cu = wb.create_sheet("Customers"); cu.append(["Customer", "Account manager", "Payment terms"])
    cu.append(["Harlow & Pike", "Dan Whitaker", "30 days"]); cu.append(["Northfield Foods", "Dan Whitaker", "45 days"])
    mg = wb.create_sheet("Margins"); mg.sheet_state = "hidden"
    mg.append(["Route", "Cost per full load (GBP)", "Margin"]); mg.append(["Leeds to Doncaster DC", 455, "34%"])
    p = os.path.join(OUT, "haulage-rates-2019.xlsx")
    wb.save(p)
    app = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
           '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
           'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
           '<Application>Microsoft Excel</Application><DocSecurity>0</DocSecurity><ScaleCrop>false</ScaleCrop>'
           '<HeadingPairs><vt:vector size="2" baseType="variant"><vt:variant><vt:lpstr>Worksheets</vt:lpstr></vt:variant>'
           '<vt:variant><vt:i4>3</vt:i4></vt:variant></vt:vector></HeadingPairs>'
           '<TitlesOfParts><vt:vector size="3" baseType="lpstr"><vt:lpstr>Rates 2019</vt:lpstr><vt:lpstr>Customers</vt:lpstr>'
           '<vt:lpstr>Margins</vt:lpstr></vt:vector></TitlesOfParts><Company>Brightwell Logistics Ltd</Company>'
           '<LinksUpToDate>false</LinksUpToDate><SharedDoc>false</SharedDoc><HyperlinksChanged>false</HyperlinksChanged>'
           '<AppVersion>15.0300</AppVersion></Properties>')
    rezip(p, {"docProps/app.xml": app,
              "docProps/core.xml": core("r.patel", "p.shah", "2019-01-21T10:03:11Z", "2019-02-04T16:05:47Z")})


def depot_photo():
    """A drawn 'photo' for the careers page, with the EXIF data a phone camera writes."""
    from PIL import Image, ImageDraw
    w, h = 960, 600
    im = Image.new("RGB", (w, h)); dr = ImageDraw.Draw(im)
    for y in range(h // 2):                                   # sky
        dr.line([(0, y), (w, y)], fill=(150 + y // 6, 190 + y // 10, 230))
    dr.rectangle([0, h // 2, w, h], fill=(120, 124, 130))       # yard
    dr.polygon([(60, 300), (60, 170), (330, 120), (600, 170), (600, 300)], fill=(196, 202, 210))  # depot
    for x in range(90, 590, 70):
        dr.rectangle([x, 210, x + 50, 300], fill=(80, 88, 100))   # loading doors
    dr.rectangle([620, 330, 900, 450], fill=(240, 240, 240)); dr.rectangle([560, 370, 620, 450], fill=(0, 120, 90))
    for cx in (590, 680, 840):
        dr.ellipse([cx - 22, 435, cx + 22, 479], fill=(30, 30, 30))
    dr.text((650, 370), "BRIGHTWELL", fill=(0, 120, 90))
    dr.text((20, h - 24), "Brightwell Lab picture (fictional company)", fill=(255, 255, 255))
    p = os.path.join(ASSETS, "wakefield-depot.jpg")
    im.save(p, quality=85)
    subprocess.run(["exiftool", "-q", "-overwrite_original", "-all=",
                    "-Make=Apple", "-Model=iPhone 13", "-Software=16.5", "-Orientation#=1",
                    "-DateTimeOriginal=2026:06:12 11:42:08", "-CreateDate=2026:06:12 11:42:08",
                    "-ModifyDate=2026:06:12 11:42:08", "-OffsetTimeOriginal=+01:00",
                    "-LensModel=iPhone 13 back dual wide camera 5.1mm f/1.6",
                    "-GPSLatitude=53.683310", "-GPSLatitudeRef=N", "-GPSLongitude=1.497720", "-GPSLongitudeRef=W",
                    "-GPSAltitude=38", "-GPSAltitudeRef=0", p], check=True)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    driver_handbook(); it_induction(); haulage_rates(); depot_photo()
    print("documents ok")
