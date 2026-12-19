#!/usr/bin/env bash
# Natlig sikkerhedsscanning af det repo stationen står i (projektets checkout).
#
# Kører som et kodetrin (`trigger.run`): ingen LLM, ingen tokens. Exit 0 = rent,
# exit 1 = fund, exit 2 = scanningen kunne ikke gennemføres. Platformen kender kun
# success/failure, så både 1 og 2 lander på «Fund»; sidste linje siger hvilken.
#
# Runneren sender kun de første og sidste ~1000 tegn af outputtet til kortet, så
# resuméet skrives TIL SIDST og holdes kort.
#
# Secrets udskrives aldrig: gitleaks kører med --redact, og resuméet viser kun regel,
# fil og linje.
set -uo pipefail

GITLEAKS_VERSION=8.30.1
OSV_VERSION=2.8.0

BIN="$HOME/.local/bin"
OUT="${TMPDIR:-/tmp}/alp-nightly-security"
mkdir -p "$BIN" "$OUT"
export PATH="$BIN:$PATH"

fail_setup() { echo "UDFALD: fejl — $*"; exit 2; }

case "$(uname -m)" in
  x86_64)  GL_ARCH=x64;   OSV_ARCH=amd64 ;;
  aarch64|arm64) GL_ARCH=arm64; OSV_ARCH=arm64 ;;
  *) fail_setup "ukendt arkitektur $(uname -m)" ;;
esac

# Værktøjerne hentes fra deres GitHub-releases og tjekkes mod releasens checksumfil.
if ! command -v gitleaks >/dev/null 2>&1; then
  base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
  tgz="gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz"
  ( cd "$OUT" && curl -fsSL -O "$base/$tgz" && curl -fsSL -o gl.sums "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
      && grep " $tgz\$" gl.sums | sha256sum -c --quiet - && tar -xzf "$tgz" gitleaks && install -m 755 gitleaks "$BIN/gitleaks" ) \
    || fail_setup "kunne ikke installere gitleaks $GITLEAKS_VERSION"
fi
if ! command -v osv-scanner >/dev/null 2>&1; then
  base="https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}"
  bin="osv-scanner_linux_${OSV_ARCH}"
  ( cd "$OUT" && curl -fsSL -O "$base/$bin" && curl -fsSL -o osv.sums "$base/osv-scanner_SHA256SUMS" \
      && grep " $bin\$" osv.sums | sha256sum -c --quiet - && install -m 755 "$bin" "$BIN/osv-scanner" ) \
    || fail_setup "kunne ikke installere osv-scanner $OSV_VERSION"
fi
command -v jq >/dev/null 2>&1 || fail_setup "jq mangler i devcontaineren"

REPO_DIR="$(pwd)"
echo "Scanner $(git -C "$REPO_DIR" remote get-url origin 2>/dev/null || echo "$REPO_DIR") @ $(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"

# --- secrets -------------------------------------------------------------------
# Arbejdstræet, ikke historikken: historikken er en engangsoprydning, ikke et natligt fund.
gitleaks dir "$REPO_DIR" --redact --no-banner --exit-code 0 \
  --report-format json --report-path "$OUT/gitleaks.json" >/dev/null 2>"$OUT/gitleaks.err"
gl_rc=$?
if [ $gl_rc -ne 0 ] || [ ! -s "$OUT/gitleaks.json" ]; then
  tail -5 "$OUT/gitleaks.err"; fail_setup "gitleaks fejlede (exit $gl_rc)"
fi
secrets=$(jq 'length' "$OUT/gitleaks.json")

# --- afhængigheder --------------------------------------------------------------
# osv-scanner: exit 0 = rent, 1 = sårbarheder, 128 = ingen lockfiler fundet (= rent).
osv-scanner scan source -r "$REPO_DIR" --format json --output "$OUT/osv.json" >/dev/null 2>"$OUT/osv.err"
osv_rc=$?
case $osv_rc in
  0|1) ;;
  128) echo '{"results":[]}' > "$OUT/osv.json" ;;
  *) tail -5 "$OUT/osv.err"; fail_setup "osv-scanner fejlede (exit $osv_rc)" ;;
esac
# Én række pr. (pakke, advisory-gruppe) med højeste CVSS. Grupper uden score tæller som "ukendt".
jq -r '.results[]?.packages[]? as $p | $p.groups[]?
       | [(.max_severity // ""), "\($p.package.ecosystem)/\($p.package.name)@\($p.package.version)", (.ids[0] as $id | (.aliases // []) | map(select(startswith("CVE-"))) | .[0] // $id)]
       | @tsv' "$OUT/osv.json" > "$OUT/advisories.tsv" || fail_setup "kunne ikke læse osv-scanners rapport"
count_ge() { awk -F'\t' -v lo="$1" -v hi="$2" '$1!="" && $1+0>=lo && $1+0<hi' "$OUT/advisories.tsv" | wc -l; }
crit=$(count_ge 9 99); high=$(count_ge 7 9); medlow=$(count_ge 0 7)
unknown=$(awk -F'\t' '$1==""' "$OUT/advisories.tsv" | wc -l)
lockfiles=$(jq '[.results[]?.source.path] | length' "$OUT/osv.json")
MIN_CVSS="${MIN_CVSS:-7}"
alarm=$(count_ge "$MIN_CVSS" 99)

# --- resumé (sidst, så det står i halen kortet viser) ---------------------------
echo
echo "== Resumé =="
echo "Secrets: $secrets (redigeret)"
if [ "$secrets" -gt 0 ]; then
  jq -r '.[:10][] | "  - \(.RuleID)  \(.File | sub("^'"$REPO_DIR"'/?"; "")):\(.StartLine)"' "$OUT/gitleaks.json"
  [ "$secrets" -gt 10 ] && echo "  … og $((secrets - 10)) til"
fi
echo "Sårbarheder: $crit kritiske (≥9), $high høje (≥7), $medlow lavere, $unknown uden score — $lockfiles lockfil(er) scannet"
if [ "$alarm" -gt 0 ]; then
  sort -t$'\t' -k1,1 -rn "$OUT/advisories.tsv" | awk -F'\t' -v lo="$MIN_CVSS" '$1!="" && $1+0>=lo {printf "  - %s  %s  %s\n", $1, $3, $2}' | head -12
  [ "$alarm" -gt 12 ] && echo "  … og $((alarm - 12)) til"
fi

if [ "$secrets" -gt 0 ] || [ "$alarm" -gt 0 ]; then
  echo "UDFALD: fund — $secrets secret(s), $crit kritiske og $high høje sårbarheder"
  exit 1
fi
echo "UDFALD: rent"
exit 0
