#!/usr/bin/env bash
# Screenshots of Zenmap with a saved Nmap XML file open, for Chapter 14. Run inside xvfb-run.
# Usage: zenmap-shots.sh <scan.xml> <output folder>
set -u
XML="$1"; OUT="$2"
zenmap -f "$XML" &
ZPID=$!
W=""
for _ in $(seq 1 80); do
  W=$(xdotool search --onlyvisible --name 'Zenmap' 2>/dev/null | head -1)
  [ -n "$W" ] && break
  sleep 0.5
done
echo "window: ${W:-none}"
[ -n "$W" ] || exit 1
sleep 4
xdotool windowmove "$W" 0 0
xdotool windowsize "$W" 1200 780
sleep 3
xdotool getwindowname "$W"
import -window root "$OUT/zenmap-1.png"
# Move through the result tabs: Nmap Output, Ports / Hosts, Topology, Host Details, Scans
for n in 2 3 4 5; do
  xdotool windowactivate --sync "$W" 2>/dev/null || true
  xdotool key --window "$W" ctrl+Page_Down
  sleep 3
  import -window root "$OUT/zenmap-$n.png"
done
# Select the first host in the list on the left, then show its Ports / Hosts tab
xdotool mousemove --window "$W" 90 230 click 1
sleep 2
import -window root "$OUT/zenmap-6.png"
kill "$ZPID" 2>/dev/null || true
