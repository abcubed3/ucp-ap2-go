#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SHARED_CSS="${ROOT_DIR}/samples/shared/demo-a11y.css"

if [[ ! -f "${SHARED_CSS}" ]]; then
  echo "ERROR: shared accessibility stylesheet not found: ${SHARED_CSS}" >&2
  exit 1
fi

TARGETS=(
  "${ROOT_DIR}/samples/ap2-mission-control/web/demo-a11y.css"
  "${ROOT_DIR}/samples/ucp-deal-hunter/web/demo-a11y.css"
  "${ROOT_DIR}/sites/ap2/demo/demo-a11y.css"
  "${ROOT_DIR}/sites/ucp/demo/demo-a11y.css"
)

drift=0
for target in "${TARGETS[@]}"; do
  rel="${target#"${ROOT_DIR}/"}"
  if [[ ! -f "${target}" ]]; then
    echo "DRIFT: missing synced copy: ${rel}" >&2
    drift=1
    continue
  fi
  if ! cmp -s "${SHARED_CSS}" "${target}"; then
    echo "DRIFT: ${rel} diverges from samples/shared/demo-a11y.css" >&2
    diff -u "${SHARED_CSS}" "${target}" >&2 || true
    drift=1
  fi
done

# Also verify demo styles.css mirrors stay in sync with samples/*/web/styles.css.
declare -a STYLE_PAIRS=(
  "samples/ap2-mission-control/web/styles.css:sites/ap2/demo/styles.css"
  "samples/ucp-deal-hunter/web/styles.css:sites/ucp/demo/styles.css"
)

for pair in "${STYLE_PAIRS[@]}"; do
  src="${ROOT_DIR}/${pair%%:*}"
  dst="${ROOT_DIR}/${pair##*:}"
  if ! cmp -s "${src}" "${dst}"; then
    echo "DRIFT: ${pair##*:} diverges from ${pair%%:*}" >&2
    diff -u "${src}" "${dst}" >&2 || true
    drift=1
  fi
done

if [[ "${drift}" -ne 0 ]]; then
  echo "ERROR: demo stylesheet drift detected. Run './scripts/build-sites-wasm.sh' (or 'task site:wasm') to resync." >&2
  exit 1
fi

echo "OK: all 4 demo-a11y.css copies match samples/shared/demo-a11y.css and demo styles.css mirrors are in sync."
