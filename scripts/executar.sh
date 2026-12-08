#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -eq 0 ]]; then
  echo 'Uso: bash scripts/executar.sh Classe [argumentos]' >&2
  exit 1
fi
exec java -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -cp 'out:out/*' "$@"
