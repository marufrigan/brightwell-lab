#!/usr/bin/env bash
# Screenshots of Zenmap with a saved Nmap XML file open, for Chapter 14. Run inside xvfb-run.
# Usage: zenmap-shots.sh <scan.xml> <output folder>
set -u
XML="$1"; OUT="$2"
zenmap -f "$XML" > "$OUT/zenmap-app.log" 2>&1 &
ZPID=$!
sleep 30
echo "zenmap running: $(kill -0 $ZPID 2>/dev/null && echo yes || echo no)"
xwininfo -root -tree 2>&1 | grep -E '^\s+0x' | head -20
W=$(xdotool search --name 'Zenmap' 2>/dev/null | tail -1)
echo "window: ${W:-none}"
if [ -n "$W" ]; then
  xdotool windowmove "$W" 0 0 2>&1; xdotool windowsize "$W" 1200 780 2>&1
  xdotool windowfocus "$W" 2>&1
  sleep 3
fi
import -window root "$OUT/zenmap-1.png"
# Move through the result tabs (Nmap Output, Ports / Hosts, Topology, Host Details, Scans)
for n in 2 3 4 5; do
  [ -n "$W" ] && xdotool key --window "$W" ctrl+Page_Down
  sleep 3
  import -window root "$OUT/zenmap-$n.png"
done
cat "$OUT/zenmap-app.log"
kill "$ZPID" 2>/dev/null || true
