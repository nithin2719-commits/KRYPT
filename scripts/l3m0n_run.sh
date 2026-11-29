#!/usr/bin/env bash
# KRYPT unattended L3m0nCTF runner. Fair play: never unlocks hints (policy.NO_HINTS).
set -uo pipefail
CONF="$HOME/.config/krypt/l3m0n.env"
LOG_DIR="$HOME/ctf-solver/workspace/l3m0n"; mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/run-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
CURL=/usr/bin/curl   # real curl, not the port-faking wrapper
echo "[l3m0n] start $(date -Is)"
[ -f "$CONF" ] || { echo "[l3m0n] NO $CONF — fill it from l3m0n.env.template first. Aborting."; exit 1; }
set -a; source "$CONF"; set +a
SITE="${SITE:-https://play.l3m0nctf.xyz}"
HDR=(); [ -n "${COOKIE:-}" ] && HDR=(-H "Cookie: ${COOKIE}")
echo "[l3m0n] probing live API shape ->"
for p in /api/challenges /api/v1/challenges /challenges /api/chals /api/v1/challs /api/me /api/user /graphql; do
  echo "=== GET ${SITE}${p} ==="; "$CURL" -sS -m 20 "${HDR[@]}" "${SITE}${p}" | head -c 1500; echo
done
echo "[l3m0n] attempting KRYPT campaign (god mode, no hints) ->"
cd "$HOME/ctf-solver"
python3 -m ctfsolver campaign "$SITE" --platform "${PLATFORM:-generic}" \
  ${TOKEN:+--token "${TOKEN}"} ${LOGIN:+--login "${LOGIN}"} \
  --strategy easy-first --concurrency 3 --json || echo "[l3m0n] campaign returned nonzero (likely custom-API adapter needed; API shape captured above)"
echo "[l3m0n] done $(date -Is) — full log: $LOG"
