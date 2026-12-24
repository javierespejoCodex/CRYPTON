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
CRYPTON_RELEASE_PUBKEY="$pub" cargo build --release -p crypton-cli -p crypton-desktop

plat="linux-$(uname -m)"
# La carpeta de compilación puede no ser `target/` (target-dir de Cargo).
bin=$(cargo metadata --no-deps --format-version 1 |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/release
set -- run -q --release -p crypton-release -- package --out "$out" --key "$key" \
  --bin "$plat=$bin/crypton" --bin "$plat=$bin/crypton-desktop" \
  --doc docs/user-guide --doc LICENSE --doc AVISOS-DE-TERCEROS.txt
if [ -n "$min" ]; then set -- "$@" --min-version "$min"; fi
cargo "$@"

"$out/bin/$plat/crypton" medium verify
