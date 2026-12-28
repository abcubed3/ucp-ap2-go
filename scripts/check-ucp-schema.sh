#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(jj --no-pager root 2>/dev/null || git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/.." && pwd))"
cd "$ROOT_DIR"

LOCKFILE="${ROOT_DIR}/conformance/upstream-lock.json"
if [ -z "${UCP_SCHEMA_VERSION:-}" ]; then
  if [ ! -f "$LOCKFILE" ]; then
    echo "ERROR: upstream lockfile not found at $LOCKFILE" >&2
    exit 1
  fi
  UCP_SCHEMA_VERSION="$(python3 - "$LOCKFILE" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)

version = doc.get("targets", {}).get("ucp_schema", {}).get("spec_version", "").strip()
if not version:
    raise SystemExit(f"ERROR: missing targets.ucp_schema.spec_version in {sys.argv[1]}")
print(version)
PY
)"
fi
UCP_SPEC_VERSION="${UCP_SPEC_VERSION:-2026-08-25}"
SCHEMAS_DIR="${ROOT_DIR}/ucp/spec/${UCP_SPEC_VERSION}/schemas"
VECTORS_FILE="${ROOT_DIR}/ucp/testdata/vectors/ucp_checkout_vectors.json"

if [ ! -d "$SCHEMAS_DIR" ]; then
  echo "ERROR: UCP schemas directory not found at $SCHEMAS_DIR" >&2
  exit 1
fi
if [ ! -f "$VECTORS_FILE" ]; then
  echo "ERROR: golden vectors file not found at $VECTORS_FILE" >&2
  exit 1
fi

run_go_schema_checks() {
  echo "=== Running pure-Go directional schema, composition, and golden vector checks ==="
  go test -v -run '^TestResolveDirectional|^TestComposeDirectional' ./ucp/internal/schematest
  go test -v -run '^TestDefaultRegistry|^TestValidate' ./ucp/spec
  go test -v -run '^TestGoldenUCPCheckoutVectors$' ./ucp
}

if ! command -v ucp-schema >/dev/null 2>&1; then
  if [ "${INSTALL_UCP_SCHEMA:-0}" = "1" ]; then
    if ! command -v cargo >/dev/null 2>&1; then
      echo "ERROR: cargo is required to install ucp-schema@${UCP_SCHEMA_VERSION}" >&2
      exit 1
    fi
    echo "=== Installing pinned ucp-schema v${UCP_SCHEMA_VERSION} via cargo ==="
    cargo install --locked ucp-schema --version "${UCP_SCHEMA_VERSION}"
  elif [ "${SKIP_UCP_SCHEMA:-0}" = "1" ]; then
    echo "NOTICE: ucp-schema CLI not found and SKIP_UCP_SCHEMA=1 set — running pure-Go schema checks only."
    run_go_schema_checks
    exit 0
  else
    echo "ERROR: ucp-schema CLI not found in PATH." >&2
    echo "Install pinned release with: cargo install --locked ucp-schema --version ${UCP_SCHEMA_VERSION}" >&2
    echo "Or set INSTALL_UCP_SCHEMA=1 (or SKIP_UCP_SCHEMA=1 locally for Go-only checks)." >&2
    exit 1
  fi
fi

echo "=== Linting ${SCHEMAS_DIR} with ucp-schema ==="
ucp-schema lint "$SCHEMAS_DIR"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "=== Extracting golden vectors from ${VECTORS_FILE} ==="
python3 - "$VECTORS_FILE" "$WORK_DIR" <<'PY'
import json
import os
import sys

vectors_path, out_dir = sys.argv[1], sys.argv[2]
with open(vectors_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

mapping = [
    ("discovery_profile", "profile.schema.json"),
    ("catalog_item", "catalog.schema.json"),
    ("cart", "cart.schema.json"),
    ("checkout_with_ap2", "checkout.schema.json"),
    ("discount_extension", "discount.schema.json"),
    ("loyalty_extension", "loyalty.schema.json"),
    ("recoverable_decline", "error.schema.json"),
]

manifest = []
for field, schema_file in mapping:
    if field not in doc:
        raise SystemExit(f"ERROR: missing vector field {field!r} in {vectors_path}")
    payload_path = os.path.join(out_dir, f"{field}.json")
    with open(payload_path, "w", encoding="utf-8") as out:
        json.dump(doc[field], out, indent=2)
    manifest.append(f"{field}\t{payload_path}\t{schema_file}")

with open(os.path.join(out_dir, "manifest.tsv"), "w", encoding="utf-8") as mf:
    mf.write("\n".join(manifest) + "\n")
PY

echo "=== Validating committed golden vectors with ucp-schema ==="
while IFS=$'\t' read -r field payload_path schema_file; do
  [ -z "$field" ] && continue
  echo "  -> validating ${field} against ${schema_file}"
  ucp-schema validate "$payload_path" \
    --schema "${SCHEMAS_DIR}/${schema_file}" \
    --response \
    --op read
done < "${WORK_DIR}/manifest.tsv"

run_go_schema_checks
echo "OK: ucp-schema lint, golden vector validation, and pure-Go checks passed."
