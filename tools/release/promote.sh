#!/bin/bash
# Makes an approved release candidate the official release: the same signed
# files become the newest release, which consoles on the official channel
# install. Then main gets the tested commit.
#
#   bash tools/release/promote.sh 1.2.0
set -euo pipefail
V=${1:?version}
REPO=Max-Zit/watchzit
cd "$(dirname "$0")/../.."
gh release view "v$V" --repo "$REPO" --json isPrerelease --jq .isPrerelease | grep -q true ||
    { echo "v$V is not a release candidate" >&2; exit 1; }
# Microsoft Defender again, on the published files: its signatures are newer
# than at the candidate (exit 0 only).
T=.gotmp/promote-$V
rm -rf "$T" && mkdir -p "$T"
gh release download "v$V" --repo "$REPO" --pattern "*.exe" --pattern "*.msi" --dir "$T"
powershell -NoProfile -ExecutionPolicy Bypass -File "${DEFENDER_SCAN:-C:/Users/Mili/Ai/qa-lab/defender-scan.ps1}" "$T/*.exe" "$T/*.msi"
rm -rf "$T"
gh release edit "v$V" --repo "$REPO" --prerelease=false --latest --title "WatchZit $V"
git fetch -q origin
git switch -q main
git merge -q --ff-only "v$V"
git push -q origin main
git switch -q develop
echo "v$V is the official release; main is at v$V"
