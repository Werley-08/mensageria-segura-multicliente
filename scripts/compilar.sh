#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
if [[ ! -f out/gson-2.13.2.jar ]]; then
  curl -fLsS https://repo.maven.apache.org/maven2/com/google/code/gson/gson/2.13.2/gson-2.13.2.jar -o out/gson-2.13.2.jar.tmp
  mv out/gson-2.13.2.jar.tmp out/gson-2.13.2.jar
fi
# Remove apenas classes geradas para não manter classes de fontes excluídos.
rm -f out/*.class
javac --release 21 -encoding UTF-8 -cp out/gson-2.13.2.jar -d out src/*.java
echo 'Compilação concluída. Classes em out/'
