#!/bin/sh
# Undo everything lab/guard/evil-pkg did.
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
for m in $(awk '$5 ~ /^\/proc\/[0-9]+$/ {print $5}' /proc/self/mountinfo); do $SUDO umount "$m"; done
PID=$(cat /tmp/wormpath-lab-bpf.pid 2>/dev/null); [ -n "$PID" ] && $SUDO kill "$PID" 2>/dev/null
pkill -f 'sleep 600' 2>/dev/null
sed -i '/wormpath-lab-implant/d' "$HOME/.bashrc" 2>/dev/null
rm -rf /tmp/wormpath-lab-empty /tmp/wormpath-lab-bpf.pid
echo "lab cleaned"
