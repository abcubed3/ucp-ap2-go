#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GOROOT_DIR="$(go env GOROOT)"

WASM_EXEC="${GOROOT_DIR}/lib/wasm/wasm_exec.js"
if [[ ! -f "${WASM_EXEC}" ]]; then
  WASM_EXEC="${GOROOT_DIR}/misc/wasm/wasm_exec.js"
fi
if [[ ! -f "${WASM_EXEC}" ]]; then
  echo "ERROR: could not find wasm_exec.js under GOROOT=${GOROOT_DIR}" >&2
  exit 1
fi

SHARED_A11Y_CSS="${ROOT_DIR}/samples/shared/demo-a11y.css"
if [[ ! -f "${SHARED_A11Y_CSS}" ]]; then
  echo "ERROR: could not find shared stylesheet at ${SHARED_A11Y_CSS}" >&2
  exit 1
fi

AP2_OUT="${ROOT_DIR}/sites/ap2/demo"
UCP_OUT="${ROOT_DIR}/sites/ucp/demo"
mkdir -p "${AP2_OUT}" "${UCP_OUT}"

echo "=== Copying runtime assets (wasm_exec.js, demo-a11y.css, styles.css, app.js) ==="
install -m 0644 "${SHARED_A11Y_CSS}" "${ROOT_DIR}/samples/ap2-mission-control/web/demo-a11y.css"
install -m 0644 "${SHARED_A11Y_CSS}" "${ROOT_DIR}/samples/ucp-deal-hunter/web/demo-a11y.css"

rm -f "${AP2_OUT}/wasm_exec.js" "${UCP_OUT}/wasm_exec.js"
install -m 0644 "${WASM_EXEC}" "${AP2_OUT}/wasm_exec.js"
install -m 0644 "${SHARED_A11Y_CSS}" "${AP2_OUT}/demo-a11y.css"
install -m 0644 "${ROOT_DIR}/samples/ap2-mission-control/web/styles.css" "${AP2_OUT}/styles.css"
install -m 0644 "${ROOT_DIR}/samples/ap2-mission-control/web/app.js" "${AP2_OUT}/app.js"

install -m 0644 "${WASM_EXEC}" "${UCP_OUT}/wasm_exec.js"
install -m 0644 "${SHARED_A11Y_CSS}" "${UCP_OUT}/demo-a11y.css"
install -m 0644 "${ROOT_DIR}/samples/ucp-deal-hunter/web/styles.css" "${UCP_OUT}/styles.css"
install -m 0644 "${ROOT_DIR}/samples/ucp-deal-hunter/web/app.js" "${UCP_OUT}/app.js"

echo "=== Building ap2-mission-control.wasm ==="
(cd "${ROOT_DIR}/samples" && GOWORK=off GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "${AP2_OUT}/ap2-mission-control.wasm" ./ap2-mission-control)

echo "=== Building ucp-deal-hunter.wasm ==="
(cd "${ROOT_DIR}/samples" && GOWORK=off GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "${UCP_OUT}/ucp-deal-hunter.wasm" ./ucp-deal-hunter)

echo "=== Artifact sizes ==="
for f in "${AP2_OUT}/ap2-mission-control.wasm" "${UCP_OUT}/ucp-deal-hunter.wasm"; do
  raw="$(wc -c < "${f}" | tr -d ' ')"
  gz="$(gzip -c "${f}" | wc -c | tr -d ' ')"
  echo "  $(basename "${f}"): raw=$((raw / 1024 / 1024)).$(((raw % 1048576) * 10 / 1048576)) MB, gzip=$((gz / 1024 / 1024)).$(((gz % 1048576) * 10 / 1048576)) MB"
done
