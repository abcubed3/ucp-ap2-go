#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FUZZTIME="${FUZZTIME:-15s}"

cd "${ROOT_DIR}"

mod_list="$(go list -m -f '{{.Dir}}')"
modules=()
while IFS= read -r mod_dir; do
  [[ -n "${mod_dir}" ]] && modules+=("${mod_dir}")
done <<< "${mod_list}"

if [[ "${#modules[@]}" -eq 0 ]]; then
  echo "ERROR: no Go workspace modules discovered from go.work" >&2
  exit 1
fi

executed_count=0

for mod_dir in "${modules[@]}"; do
  rel_mod="${mod_dir#"${ROOT_DIR}/"}"
  cd "${mod_dir}"

  pkg_list="$(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...)"
  pkgs=()
  while IFS= read -r pkg; do
    [[ -n "${pkg}" ]] && pkgs+=("${pkg}")
  done <<< "${pkg_list}"

  if [[ "${#pkgs[@]}" -eq 0 ]]; then
    continue
  fi

  for pkg in "${pkgs[@]}"; do
    list_output="$(go test -list='^Fuzz' "${pkg}")"

    targets=()
    while IFS= read -r line; do
      if [[ "${line}" =~ ^Fuzz[[:alnum:]_]*$ ]]; then
        targets+=("${line}")
      fi
    done <<< "${list_output}"

    if [[ "${#targets[@]}" -eq 0 ]]; then
      continue
    fi

    for target in "${targets[@]}"; do
      echo "=== Fuzzing ${rel_mod}: ${pkg} (${target}, fuzztime=${FUZZTIME}) ==="
      go test -run=^$ -fuzz="^${target}$" -fuzztime="${FUZZTIME}" "${pkg}"
      executed_count=$((executed_count + 1))
    done
  done
done

if [[ "${executed_count}" -eq 0 ]]; then
  echo "ERROR: zero Go fuzz targets were discovered or executed" >&2
  exit 1
fi

echo "=== Completed ${executed_count} Go fuzz target(s) cleanly (fuzztime=${FUZZTIME}) ==="
