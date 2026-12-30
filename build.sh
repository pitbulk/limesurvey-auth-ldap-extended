#!/usr/bin/env bash
#
# Builds the release package of the plugin, to install it from the Plugin Manager of LimeSurvey:
#
#   dist/AuthLDAPExtended-<version>.zip
#
# Usage: ./build.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PLUGIN="AuthLDAPExtended"
VERSION="$(sed -n 's:.*<version>\([0-9][0-9.]*\)</version>.*:\1:p' "$ROOT/$PLUGIN/config.xml" | head -1)"
DIST="$ROOT/dist"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# auth_ldap_hooks.php is the file with the hooks of a site: it is not part of the plugin
rsync -a --exclude 'auth_ldap_hooks.php' --exclude '.DS_Store' --exclude '*.swp' "$ROOT/$PLUGIN" "$WORK/"

mkdir -p "$DIST"
ZIP="$DIST/$PLUGIN-$VERSION.zip"
rm -f "$ZIP"
(cd "$WORK" && zip -qrX "$ZIP" "$PLUGIN")
echo "$ZIP"
