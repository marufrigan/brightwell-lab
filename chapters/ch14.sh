#!/usr/bin/env bash
# Chapter 14: Host Discovery and Port Scanning (Nmap and Zenmap)
# Nmap is ACTIVE: it sends packets to the target. Run it only against systems you have written
# permission to test, inside the agreed testing window. In the lab, every target is on your own machine.
#
# First switch the lab to the active testing window (Monday 25 January 2027). This needs nftables and
# python3-paramiko (sudo apt install -y nftables python3-paramiko). Go back with: sudo ./lab.sh passive
cd ~/brightwell-lab && sudo ./lab.sh active
nmap --version | head -1
cd ~/recon/brightwell
mkdir -p scans

# 14.4 Step 1: who is up?
sudo nmap -sn 198.51.100.0/27 198.51.100.64/28
sudo nmap -sn 198.51.100.0/27 198.51.100.64/28 -oG - | awk '/Up$/{print $2}' | tee scans/live.txt

# 14.5 Step 2: the 1,000 most common ports
sudo nmap 198.51.100.20
sudo nmap -iL scans/live.txt -oN scans/top1000.txt | grep -E 'report for|open'

# 14.6 Step 3: all 65,535 ports on the two VPNs (takes a few minutes)
sudo nmap -p- -T4 198.51.100.10,65

# 14.7 Step 4: what software is listening?
sudo nmap -sV -p 22,80,443,10443 --open -iL scans/live.txt -oN scans/versions.txt | grep -E 'report for|open'

# 14.8 Step 5: Nmap's default scripts
sudo nmap -sC -p 443,10443 198.51.100.10
sudo nmap -sC -p 80 198.51.100.30
sudo nmap -sC -p 22 198.51.100.66,69

# 14.9 Step 6: save everything for the report, then open it in Zenmap
sudo nmap -sV -sC -p 22,80,443,10443 --open -iL scans/live.txt -oA scans/brightwell-2027-01-25 > /dev/null
ls scans/
grep -c 'state="open"' scans/brightwell-2027-01-25.xml
# sudo apt install -y zenmap      (if Zenmap is not installed)
# zenmap -f scans/brightwell-2027-01-25.xml

# Full reference: https://nmap.org/book/man.html   Scripts: https://nmap.org/nsedoc/
