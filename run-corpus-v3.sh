#!/bin/bash
# run-corpus-v3.sh -- 18 more repos: 15 at HEAD, 3 at pinned older tags
# (tag repos exercise old dependency graphs). Same machinery as run-corpus.sh.
set -u
source /home/u10000/.profile
case "${GOTOOLCHAIN:-}" in go1.2*) ;; *) export GOTOOLCHAIN=go1.26.0 ;; esac
GM=/home/u10000/tmp/bin/govulnmin
GOVULNCHECK=${GOVULNCHECK:-$(command -v govulncheck || echo /tmp/bin/govulncheck)}
WRAP=/tmp/govulncheck-corpus-wrapper.sh
[ -x "$WRAP" ] || { printf '#!/bin/bash\nexec %s -scan module -json -C "$PWD"\n' "$(command -v "$GOVULNCHECK")" > "$WRAP"; chmod +x "$WRAP"; }
WORK=/tmp/corpus3
RESULTS=/rool-drive/projects/govulnmin/corpus-v3-results.md
OUTDIR=/rool-drive/projects/govulnmin/corpus-logs
mkdir -p "$WORK" "$OUTDIR"
[ -x "$GM" ] || { echo "build govulnmin first" >&2; exit 2; }

# repo|ref  (ref empty = default branch HEAD)
# repo|ref  (ref empty = default branch HEAD)
REPOS=(
  "spf13/viper|"
  "jackc/pgx|"
  "redis/go-redis|v9.5.1"
  "kubernetes/client-go|v0.29.0"
  "aws/aws-sdk-go-v2|"
  "google/uuid|"
  "golang/protobuf|v1.33.0"
  "golang/mod|"
  "go-sql-driver/mysql|"
  "mattn/go-sqlite3|"
  "gitleaks/gitleaks|"
  "aquasecurity/trivy|"
  "grpc-ecosystem/grpc-gateway|"
  "coreos/go-oidc|"
  "golang-jwt/jwt|v5.0.0"
  "gofiber/fiber|"
  "valyala/fasthttp|"
  "Masterminds/sprig|"
)

[ "${1:-}" = "--dry-run" ] && { printf '  %s\n' "${REPOS[@]}"; exit 0; }

printf '# govulnmin corpus v3 — %s UTC\n\n| repo | ref | exit | notes |\n|---|---|---|---|\n' "$(date -u '+%F %H:%M')" > "$RESULTS"
i=0; bad=0
for entry in "${REPOS[@]}"; do
  repo=${entry%|*}; ref=${entry#*|}
  i=$((i+1)); name=$(basename "$repo"); log="$OUTDIR/v3-${name}.log"
  echo "[$i/${#REPOS[@]}] $repo @ ${ref:-HEAD}" >&2
  rm -rf "$WORK/$name"
  args=(--depth 1 -q)
  [ -n "$ref" ] && args+=(--branch "$ref")
  if ! git clone "${args[@]}" "https://github.com/$repo" "$WORK/$name" >>"$log" 2>&1; then
    printf '| %s | %s | clone-fail | |\n' "$repo" "$ref" >> "$RESULTS"; rm -rf "$WORK/$name"; continue
  fi
  {
    echo "## $repo @ ${ref:-HEAD} $(date -u '+%F %T')Z"
    echo "--- go.mod head:"
    head -5 "$WORK/$name/go.mod" 2>/dev/null || echo "(no root go.mod)"
    echo "--- govulnmin run:"
    ( cd "$WORK/$name" && "$GM" -dir . -govulncheck "$WRAP" ) ; echo "EXIT=$?"
  } >>"$log" 2>&1
  rc=$(grep -o 'EXIT=[0-9]*' "$log" | tail -1 | cut -d= -f2)
  notes=""
  [ "$rc" = "1" ] && notes="findings remain"
  [ "$rc" = "2" ] && { notes="error"; bad=$((bad+1)); }
  [ "$rc" = "0" ] || [ "$rc" = "1" ] || bad=$((bad+1))
  printf '| %s | %s | %s | %s [log](%s) |\n' "$repo" "${ref:--}" "${rc:-?}" "$notes" "$log" >> "$RESULTS"
  rm -rf "$WORK/$name"
done
printf '\n- finished %sZ, exits other than 0: %s/18\n' "$(date -u '+%T')" "$bad" >> "$RESULTS"
echo Done: "$RESULTS" >&2
