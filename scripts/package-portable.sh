#!/usr/bin/env sh
# Arma y firma un medio CRYPTON Portable para Linux (etapa 2, ADR-0014).
# Uso: scripts/package-portable.sh <clave-de-publicación> <carpeta-de-salida> [versión-mínima]
# Ver scripts/package-portable.ps1 para el detalle de los pasos.
set -eu
key="$1"; out="$2"; min="${3:-}"
cd "$(dirname "$0")/.."

pub=$(cargo run -q --release -p crypton-release -- pubkey "$key" | head -n 1)
case "$pub" in
  *[!0-9a-f]* | "") echo "clave pública no válida: $pub" >&2; exit 1 ;;
esac
programs=$(mktemp -d); trap 'rm -rf "$programs"' EXIT
scripts/compilar-linux.sh "$pub" "$programs"

plat="linux-$(uname -m)"
bin="$programs"
set -- run -q --release -p crypton-release -- package --out "$out" --key "$key" \
  --bin "$plat=$bin/crypton" --bin "$plat=$bin/crypton-desktop" \
  --doc docs/user-guide --doc LICENSE --doc AVISOS-DE-TERCEROS.txt
if [ -n "$min" ]; then set -- "$@" --min-version "$min"; fi
cargo "$@"

"$out/bin/$plat/crypton" medium verify
