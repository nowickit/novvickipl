#!/bin/sh
# Downloads this month's DB-IP Lite databases (city + ASN, CC BY 4.0, https://db-ip.com)
# and copies them to geo/ in the hosting home directory, next to web.ini, outside the web root.
# DB-IP publishes a new edition every month; run this once a month.
set -eu
DEST="${GEO_DEST:-$HOME/.COVolumes/_OVH FTP/geo}"
MONTH="${1:-$(date +%Y-%m)}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for db in city asn; do
  curl -fsS -o "$TMP/$db.mmdb.gz" "https://download.db-ip.com/free/dbip-$db-lite-$MONTH.mmdb.gz"
  gunzip "$TMP/$db.mmdb.gz"
done
mkdir -p "$DEST"
for db in city asn; do
  cp -X "$TMP/$db.mmdb" "$DEST/dbip-$db-lite.mmdb.new"
  mv -f "$DEST/dbip-$db-lite.mmdb.new" "$DEST/dbip-$db-lite.mmdb"
done
echo "DB-IP Lite $MONTH installed in $DEST"
