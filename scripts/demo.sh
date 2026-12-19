#!/usr/bin/env bash
# End-to-end demo: back up, get hit by simulated ransomware, detect it,
# and restore the last clean snapshot.
set -euo pipefail
cd "$(dirname "$0")/.."
go build -o bin/vaultline ./cmd/vaultline
go build -o bin/attack ./scripts/attack

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SRC=$W/data REPO=$W/repo
V=bin/vaultline

echo "== 1. create 200 files and take the first backup"
bin/attack -gen "$SRC"
$V backup -repo "$REPO" -src "$SRC"

echo; echo "== 2. normal day: edit one document, back up again (incremental)"
echo "meeting notes: renewal approved" >> "$SRC/dept03/doc0003.txt"
$V backup -repo "$REPO" -src "$SRC"

echo; echo "== 3. ransomware encrypts 70% of files, renames them, drops a note"
bin/attack -encrypt "$SRC"
$V backup -repo "$REPO" -src "$SRC"

echo; echo "== 4. find the last clean recovery point"
$V snapshots -repo "$REPO"
$V scan -repo "$REPO"

echo; echo "== 5. scrub the repository, then restore the clean snapshot"
$V verify -repo "$REPO"
CLEAN=$($V scan -repo "$REPO" | awk '/last clean recovery point/ {print $NF}')
$V restore -repo "$REPO" -snap "$CLEAN" -dst "$W/recovered"
grep -q "renewal approved" "$W/recovered/dept03/doc0003.txt" && echo "recovered data includes the edit from step 2 ✔"
