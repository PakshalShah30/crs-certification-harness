#!/usr/bin/env bash
# Shortcut for `python -m crs_harness run`. Extra options are passed along:
#
#   ./run_certification.sh
#   ./run_certification.sh --target targets/my-partner.yaml --label "Release 2.4"
#
# Exits with 1 if any check fails. Against the bundled API that is expected,
# because it has nine deliberate defects.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
exec "${PYTHON_BIN:-python3}" -m crs_harness run "$@"
