# Build (once) the development databases and run the parser-differential pack on them, in the worker image.
# Mounts: /src (snapshots), /pack (the pack, read-only), /db (databases), /out (results).
set -eu
cp -r /pack /tmp/pack
for snap in $SNAPS; do
  if [ ! -d "/db/$snap" ]; then
    codeql database create "/db/$snap" --language=javascript --source-root="/src/$snap" --threads=0 --ram=6000 > "/out/create-$snap.log" 2>&1
  fi
done
codeql query compile --threads=0 /tmp/pack/queries/*.ql > /out/compile.log 2>&1 || { cat /out/compile.log; exit 1; }
for snap in $SNAPS; do
  ts=$(date +%s)
  codeql database analyze "/db/$snap" /tmp/pack/queries --format=sarif-latest --output="/out/pack-$snap.sarif" --threads=0 --ram=6000 --rerun > "/out/analyze-$snap.log" 2>&1
  echo "$snap analyze_seconds=$(( $(date +%s) - ts ))"
done
