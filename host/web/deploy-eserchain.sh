#!/usr/bin/env bash
# Publish the web page at https://eserchain.org/egekey/ (run on the server that
# hosts eserchain.org). nginx serves /var/www/egekey-stellar/ under /egekey/,
# with its own CSP (see /home/eserchain/deploy/nginx-eserchain.conf); the
# eserchain.org site itself is not touched.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest=/var/www/egekey-stellar
(cd "$here/.." && npm run web:build)
mkdir -p "$dest"
rsync -a --delete "$here/dist/" "$dest/"
chmod -R a+rX "$dest"
echo "published to $dest (https://eserchain.org/egekey/)"
