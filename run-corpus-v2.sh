#!/bin/bash
# run-corpus-v2.sh -- differential + shape tests for govulnmin.
# Bucket A: repos pinned at pre-fix tags with known GO- IDs (expect findings).
# Bucket B: pathological shapes built synthetically from a clean clone
#           (vendor/, replace, go.work).
set -u
source /home/u10000/.profile
export GOTOOLCHAIN=go1.26.0
GM=/home/u10000/tmp/bin/govulnmin
WRAP=/tmp/govulncheck-corpus-wrapper.sh
[ -x "$WRAP" ] || { printf '#!/bin/bash\nexec /tmp/bin/govulncheck -scan module -json -C "$PWD"\n' > "$WRAP"; chmod +x "$WRAP"; }
WORK=/tmp/corpus2
RESULTS=/rool-drive/projects/govulnmin/corpus-v2-results.md
OUTDIR=/rool-drive/projects/govulnmin/corpus-logs
mkdir -p "$WORK" "$OUTDIR"
expect=0; total=0

printf '# govulnmin corpus v2 — differential + shapes — %s UTC\n\n| case | exit | expected | got | notes |\n|---|---|---|---|---|\n' "$(date -u '+%F %H:%M')" > "$RESULTS"

row() { # case exit expected got notes
  printf '| %s | %s | %s | %s | %s [log](%s) |\n' "$1" "$2" "$3" "$4" "$5" "$OUTDIR/$1.log" >> "$RESULTS"
}

gov() { # dir extra-args... ; appends EXIT=n to $OUTDIR/$CASE.log
  local d="$1"; shift
  { echo "--- govulnmin $* on $d:"; ( cd "$d" && "$GM" "$@" -dir . -govulncheck "$WRAP" ); echo "EXIT=$?"; } >> "$OUTDIR/$CASE.log" 2>&1
  grep -o 'EXIT=[0-9]*' "$OUTDIR/$CASE.log" | tail -1 | cut -d= -f2
}

# ---- Bucket A: differential (pre-fix tags, expect specific advisories, -all)
CASE=websocket-v153; rm -rf "$WORK/$CASE"; total=$((total+1))
git clone --depth 1 -q --branch v1.5.3 https://github.com/gorilla/websocket "$WORK/$CASE" >>"$OUTDIR/$CASE.log" 2>&1
rc=$(gov "$WORK/$CASE" -all)
rc=${rc:-9}
got=$(grep -o 'GO-[0-9]*' "$OUTDIR/$CASE.log" | sort -u | tr '\n' ' ')
[ "$rc" = 1 ] && expect=$((expect + (rc == 1 ? 1 : 0) ))
row "$CASE" "$rc" "GO-2026-6278 finding, plan->pseudo-version" "${got:-none}" "exit 1 expected"

CASE=jwt-v510; rm -rf "$WORK/$CASE"; total=$((total+1))
git clone --depth 1 -q --branch v5.1.0 https://github.com/golang-jwt/jwt "$WORK/$CASE" >>"$OUTDIR/$CASE.log" 2>&1
rc=$(gov "$WORK/$CASE" -all)
rc=${rc:-9}
got=$(grep -o 'GO-[0-9]*' "$OUTDIR/$CASE.log" | sort -u | tr '\n' ' ')
expect=$((expect + (rc == 1 ? 1 : 0) ))
row "$CASE" "$rc" "GO-2024-2948 finding (fixed 5.2.2)" "${got:-none}" "exit 1 expected"

# ---- Bucket B: shapes, all built from a clean golang-jwt HEAD clone
rm -rf "$WORK/base"; git clone --depth 1 -q https://github.com/golang-jwt/jwt "$WORK/base"

CASE=shape-vendor; rm -rf "$WORK/$CASE"; cp -r "$WORK/base" "$WORK/$CASE"; total=$((total+1))
( cd "$WORK/$CASE" && go mod vendor ) >>"$OUTDIR/$CASE.log" 2>&1
rc=$(gov "$WORK/$CASE")
rc=${rc:-9}
expect=$((expect + (rc == 0 ? 1 : 0) ))
row "$CASE" "$rc" "exit 0 or clean vendor error" "" "vendor/ present (known limitation)"

CASE=shape-replace-downgrade; rm -rf "$WORK/$CASE"; cp -r "$WORK/base" "$WORK/$CASE"; total=$((total+1))
( cd "$WORK/$CASE" && go mod edit -require=github.com/gorilla/websocket@v1.5.3 -replace=github.com/gorilla/websocket=github.com/gorilla/websocket@v1.5.2 ) >>"$OUTDIR/$CASE.log" 2>&1
rc=$(gov "$WORK/$CASE" -all)
rc=${rc:-9}
expect=$((expect + (rc == 1 ? 1 : 0) ))
row "$CASE" "$rc" "reports replaced module, not a bogus bump" "" "regression test for 6e0d880"

CASE=shape-gowork; rm -rf "$WORK/$CASE"; total=$((total+1))
mkdir -p "$WORK/$CASE/app" "$WORK/$CASE/lib"
cp -r "$WORK/base/." "$WORK/$CASE/app/"
mv "$WORK/$CASE/app/go.mod" "$WORK/$CASE/app/go.mod.bak" 2>/dev/null
( cd "$WORK/$CASE/app" && mv go.mod.bak go.mod && go mod edit -module example.com/app )
( cd "$WORK/$CASE/lib" && go mod init example.com/lib ) >>"$OUTDIR/$CASE.log" 2>&1
printf 'go 1.24\n\nuse (\n\t./app\n\t./lib\n)\n' > "$WORK/$CASE/go.work"
rc=$(gov "$WORK/$CASE")
rc=${rc:-9}
expect=$((expect + (rc == 2 ? 1 : 0) ))
row "$CASE" "$rc" "exit 2 with clear message (go.work unsupported)" "" "workspace shape"

cat >>"$RESULTS" <<DONE

## Summary
- finished: $(date -u '+%F %T')Z
- met expectations: $expect / $total
DONE
echo "Done. $RESULTS" >&2
