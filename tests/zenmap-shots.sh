#!/usr/bin/env bash
# Screenshots of Zenmap with a saved Nmap XML file open, for Chapter 14. Run inside xvfb-run.
# Usage: zenmap-shots.sh <scan.xml> <output folder>
set -u
XML="$1"; OUT="$2"
zenmap -f "$XML" > "$OUT/zenmap-app.log" 2>&1 &
ZPID=$!
sleep 25
echo "zenmap running: $(kill -0 $ZPID 2>/dev/null && echo yes || echo no)"
# As a normal user Zenmap first shows a "Non-root user" notice at the top left: press its OK button.
import -window root "$OUT/zenmap-0.png"
for w in $(xdotool search --name '.' 2>/dev/null); do echo "win $w: $(xdotool getwindowname $w 2>/dev/null) $(xdotool getwindowgeometry $w 2>/dev/null | tr '\n' ' ')"; done
xdotool mousemove 199 128 click 1; sleep 4
W=$(xdotool search --name 'Zenmap' 2>/dev/null | tail -1)
echo "window: ${W:-none}"
if [ -n "$W" ]; then
  xdotool windowmove "$W" 0 0 2>&1; xdotool windowsize "$W" 1200 780 2>&1
  sleep 3
  xdotool getwindowgeometry "$W" 2>&1
fi
import -window root "$OUT/zenmap-1.png"
# Click into the window so it has the keyboard, then step through the result tabs
# (Nmap Output, Ports / Hosts, Topology, Host Details, Scans).
xdotool mousemove 700 500 click 1; sleep 1
for n in 2 3 4 5; do
  xdotool key ctrl+Page_Down
  sleep 3
  import -window root "$OUT/zenmap-$n.png"
done
cat "$OUT/zenmap-app.log"
kill "$ZPID" 2>/dev/null || true
