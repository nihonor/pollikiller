#!/bin/sh
# Runs on the web server every few minutes (systemd timer "pollikiller-sync").
# Copies the download page from the GitHub repository's main branch into the web root when it changes,
# so a push to GitHub reaches the server without anyone logging in to it.
set -eu
SRC="https://raw.githubusercontent.com/nihonor/pollikiller/main/website/index.html"
DEST="/var/www/pollikiller/index.html"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

curl -fsSL --max-time 30 "$SRC" -o "$TMP"
# Refuse anything that is not the expected page (an error page, an empty file, a truncated download).
grep -q "<title>Repo Malware Scanner</title>" "$TMP"
grep -q "</html>" "$TMP"
[ "$(wc -c < "$TMP")" -gt 2000 ]

if ! cmp -s "$TMP" "$DEST"; then
  install -m 644 -o root -g root "$TMP" "$DEST"
  echo "download page updated"
fi
