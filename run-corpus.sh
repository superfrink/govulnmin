#!/bin/bash
# run-corpus.sh -- run govulnmin against 15 public Go repos, one at a time,
# recording results to /rool-drive (durable). Clones live in /tmp and are
# deleted after each repo so the 2 GB disk quota is never the limit.
#
# Usage: bash run-corpus.sh [--dry-run]
# Requires: govulncheck on PATH (or set GOVULNCHECK), govulnmin built (GOVULNMIN).
set -u

source /home/u10000/.profile
case "${GOTOOLCHAIN:-}" in go1.2*) ;; *) export GOTOOLCHAIN=go1.26.0 ;; esac

WORK=/tmp/corpus
RESULTS=/rool-drive/projects/govulnmin/corpus-results.md
OUTDIR=/rool-drive/projects/govulnmin/corpus-logs
mkdir -p "$WORK" "$OUTDIR"

GOVULNMIN=${GOVULNMIN:-$HOME/tmp/bin/govulnmin}
GOVULNCHECK=${GOVULNCHECK:-$(command -v govulncheck || echo /tmp/bin/govulncheck)}

# 15 repos, HEAD of default branch. Bucket mix: large graphs, web servers,
# x/ libs, a repo known to pin vulnerable deps at some point (gorilla/websocket).
REPOS=(
  docker/cli
  gin-gonic/gin
  spf13/cobra
  grpc/grpc-go
  prometheus/client_golang
  gorilla/websocket
  go-chi/chi
  stretchr/testify
  golang-jwt/jwt
  labstack/echo
  golang/crypto
  golang/net
  minio/minio-go
  sirupsen/logrus
  rs/zerolog
)

if [ "${1:-}" = "--dry-run" ]; then
  echo "Would run ${#REPOS[@]} repos:"
  printf '  %s\n' "${REPOS[@]}"
  echo "Results -> $RESULTS ; logs -> $OUTDIR"
  exit 0
fi

if [ ! -x "$GOVULNMIN" ]; then
  echo "govulnmin not built at $GOVULNMIN -- build it first, e.g.:" >&2
  echo "  source ~/.profile && export GOTOOLCHAIN=go1.26.0" >&2
  echo "  cd /rool-drive/projects/govulnmin && go build -o ~/tmp/bin/govulnmin ." >&2
  exit 2
fi
if ! command -v "$GOVULNCHECK" >/dev/null 2>&1; then
  echo "govulncheck not on PATH -- install once with:" >&2
  echo "  go install golang.org/x/vuln/cmd/govulncheck@v1.10.0" >&2
  exit 2
fi

# Module-scan wrapper: full symbol analysis OOMs this 512 MB box, and the
# trimmed GOROOT breaks package loading without -scan module (2026-11-24 note).
WRAP=/tmp/govulncheck-corpus-wrapper.sh
printf '#!/bin/bash\nexec %s -scan module -json -C "$PWD"\n' "$(command -v "$GOVULNCHECK")" > "$WRAP"
chmod +x "$WRAP"
GOVULNCHECK="$WRAP"

date_pct() { df --output=pcent /tmp | tail -1 | tr -d ' '; }
disk_guard() {
  # bail out if /tmp grows past 80% -- protects the shared overlay
  if [ "$(df --output=pcent /tmp | tail -1 | tr -dc '0-9')" -gt 80 ]; then
    echo "FATAL: /tmp over 80% full, aborting" >&2
    exit 2
  fi
}

printf '# govulnmin corpus run — started %s UTC\n\n' "$(date -u '+%Y-%m-%d %H:%M')" > "$RESULTS"
printf '| repo | exit | findings reached | notes |\n|---|---|---|---|\n' >> "$RESULTS"

i=0
fail=0
for repo in "${REPOS[@]}"; do
  i=$((i+1))
  name=$(basename "$repo")
  log="$OUTDIR/${name}.log"
  echo "[$i/${#REPOS[@]}] $repo" >&2
  disk_guard
  rm -rf "$WORK/$name"
  if ! git clone --depth 1 --quiet "https://github.com/$repo" "$WORK/$name" >>"$log" 2>&1; then
    printf '| %s | clone-fail | - | [log](%s) |\n' "$repo" "$log" >> "$RESULTS"
    fail=$((fail+1)); rm -rf "$WORK/$name"; continue
  fi
  # skip repos with no go.mod (shouldn't happen, but cheap)
  if [ ! -f "$WORK/$name/go.mod" ] && [ -z "$(find "$WORK/$name" -maxdepth 2 -name go.mod | head -1)" ]; then
    printf '| %s | no-gomod | - | |\n' "$repo" >> "$RESULTS"
    rm -rf "$WORK/$name"; continue
  fi
  {
    echo "## $repo  $(date -u '+%F %T')Z"
    echo "--- go.mod go/toolchain lines:"
    grep -E '^(go|toolchain|replace|exclude) ' "$WORK/$name/go.mod" || true
    echo "--- govulnmin run:"
    ( cd "$WORK/$name" && "$GOVULNMIN" -dir . -govulncheck "$WRAP" ) ; echo "EXIT=$?"
  } >>"$log" 2>&1
  rc=$(grep -o 'EXIT=[0-9]*' "$log" | tail -1 | cut -d= -f2)
  [ "$rc" = "0" ] || fail=$((fail+1))
  reached=$(grep -c 'advisory' "$log" || true)
  notes=""
  [ "$rc" = "1" ] && notes="findings remain"
  [ "$rc" = "2" ] && notes="error"
  [ "$(grep -c 'no fix available' "$log")" -gt 0 ] && notes="$notes; no-fix-available"
  printf '| %s | %s | %s | %s [log](%s) |\n' "$repo" "${rc:-?}" "$reached" "$notes" "$log" >> "$RESULTS"
  rm -rf "$WORK/$name"
done

cat >>"$RESULTS" <<DONE

## Summary
- finished: $(date -u '+%F %T')Z
- repos with non-zero exit: $fail / ${#REPOS[@]}
- /tmp usage at end: $(date_pct)
DONE

echo "Done. Results: $RESULTS" >&2
