#!/usr/bin/env python3
"""Chapter 16: screenshots of SpiderFoot's web interface (run after capture-ch16.sh, with the
SpiderFoot web server on 127.0.0.1:5001). Saves PNGs in ~/shots/ch16. Needs chromium,
chromium-driver and python3-selenium."""
import json, os, time, urllib.request
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.service import Service

out = os.path.expanduser("~/shots/ch16"); os.makedirs(out, exist_ok=True)
base = "http://127.0.0.1:5001"
scans = json.load(urllib.request.urlopen(base + "/scanlist"))
print("scans:", [(s[0], s[1], s[6], s[8]) for s in scans])
sid = scans[0][0]
o = webdriver.ChromeOptions()
for a in ("--headless=new", "--no-sandbox", "--disable-gpu", "--window-size=1400,900", "--force-device-scale-factor=1"):
    o.add_argument(a)
o.binary_location = "/usr/bin/chromium"
d = webdriver.Chrome(options=o, service=Service("/usr/bin/chromedriver"))
def shot(name, wait=4):
    time.sleep(wait); d.save_screenshot(f"{out}/{name}.png"); print("saved", name)
d.get(base + "/"); shot("scans")
d.get(f"{base}/scaninfo?id={sid}"); shot("summary", 6)
for label, name in (("Browse", "browse"), ("Correlations", "correlations"), ("Graph", "graph")):
    try:
        el = d.find_element(By.XPATH, f"//a[contains(normalize-space(.), '{label}')]")
        el.click(); shot(name, 5)
    except Exception as e:
        print("no tab", label, e)
try:
    d.find_element(By.XPATH, "//a[contains(normalize-space(.), 'Browse')]").click(); time.sleep(4)
    el = d.find_element(By.XPATH, "//a[contains(normalize-space(.), 'Internet Name')]")
    el.click(); shot("browse-names", 5)
except Exception as e:
    print("browse detail failed", e)
d.quit()
