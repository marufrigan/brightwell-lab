#!/usr/bin/env bash
# Chapter 14 terminal figures: host discovery and port scanning with Nmap, against the lab in its
# active phase (sudo ./lab.sh active: Brightwell on Monday 25 January 2027).
# Run as the kali user (with sudo) with the lab running, after the other chapters' captures.
# The lab answers on your own machine, so the timings are much shorter than on the internet.
set -u
WS="$HOME/recon/brightwell"; mkdir -p "$WS/scans"
fig() { printf '@@FIG %s\n' "$1"; }
run() { local dir="$1" shown="$2" real="${3:-$2}"; printf '@@CMD %s\t%s\n' "$dir" "$shown"; printf '[ch14 %s] %s\n' "$(date +%T)" "$shown" >&2; (cd "${dir/#\~/$HOME}" && bash -c "$real" 2>&1); printf '@@END\n'; }
# Nmap prints the time it started. Show the time in the story (Monday 25 January 2027) instead of the
# day CI ran. Nothing else in the output is changed.
at() { printf "sed -E 's/^(Starting Nmap .* at ).*/\\\\1%s/'" "2027-01-25 $1 +0000"; }
R="198.51.100.0/27 198.51.100.64/28"

# 14.3 Switch the lab to the active testing window
fig fig14-1
run "~/brightwell-lab" "sudo ./lab.sh active"
run "~" "nmap --version | head -1"

# 14.4 Step 1: who is up?
fig fig14-2
run "$WS" "sudo nmap -sn $R" "sudo nmap -sn $R | $(at 09:06)"
fig fig14-3
run "$WS" "sudo nmap -sn $R -oG - | awk '/Up\$/{print \$2}' | tee scans/live.txt"

# 14.5 Step 2: the 1,000 most common ports
fig fig14-4
run "$WS" "sudo nmap 198.51.100.20" "sudo nmap 198.51.100.20 | $(at 09:08)"
fig fig14-5
run "$WS" "sudo nmap -iL scans/live.txt -oN scans/top1000.txt | grep -E 'report for|open'"

# 14.6 Step 3: every port on the VPNs
fig fig14-6
run "$WS" "sudo nmap -p- -T4 198.51.100.10,65" "timeout 1500 sudo nmap -p- -T4 198.51.100.10,65 | $(at 09:18)"

# 14.7 Step 4: versions
fig fig14-7
run "$WS" "sudo nmap -sV -p 22,80,443,10443 --open -iL scans/live.txt -oN scans/versions.txt | grep -E 'report for|open'"

# 14.8 Step 5: default scripts
fig fig14-8
run "$WS" "sudo nmap -sC -p 443,10443 198.51.100.10" "sudo nmap -sC -p 443,10443 198.51.100.10 | $(at 09:40)"
fig fig14-9
run "$WS" "sudo nmap -sC -p 80 198.51.100.30" "sudo nmap -sC -p 80 198.51.100.30 | $(at 09:42)"
fig fig14-10
run "$WS" "sudo nmap -sC -p 22 198.51.100.66,69" "sudo nmap -sC -p 22 198.51.100.66,69 | $(at 09:44)"

# 14.9 Step 6: save everything for the report
fig fig14-11
run "$WS" "sudo nmap -sV -sC -p 22,80,443,10443 --open -iL scans/live.txt -oA scans/brightwell-2027-01-25 > /dev/null"
run "$WS" "ls scans/"
run "$WS" "grep -c 'state=\"open\"' scans/brightwell-2027-01-25.xml"

# For the author only: the full saved results and a few extra checks
fig fig14-x
run "$WS" "cat scans/brightwell-2027-01-25.nmap"
run "$WS" "cat scans/top1000.txt"
run "$WS" "sudo nmap --reason -p 80,443 198.51.100.30"
run "$WS" "sudo nmap -sn --reason 198.51.100.25,68"
run "$WS" "sudo nmap --script ssh-auth-methods -p 22 198.51.100.66,69"
run "$WS" "sudo nmap -sV -p 22 198.51.100.66"
run "$WS" "nmap -sT -p 443 198.51.100.10"

# Zenmap screenshots (need a display: CI uses xvfb-run). PNGs go to ~/shots for the workflow to print.
if command -v zenmap >/dev/null && command -v xvfb-run >/dev/null; then
  mkdir -p "$HOME/shots"
  sudo chmod o+r "$WS"/scans/* 2>/dev/null
  timeout 180 xvfb-run -a -s "-screen 0 1200x780x24" bash "$(dirname "$0")/zenmap-shots.sh" "$WS/scans/brightwell-2027-01-25.xml" "$HOME/shots" \
    > "$HOME/shots/zenmap.log" 2>&1 || true
fi
