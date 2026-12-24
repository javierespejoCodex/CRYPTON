#!/usr/bin/env sh
# Compila los programas de Linux para publicarlos, sin la clave privada.
# Uso: scripts/compilar-linux.sh <clave-pública-hex> <carpeta-de-salida>
# Las rutas de este equipo (que incluyen el nombre de usuario) no quedan dentro
# de los programas; si quedara alguna, no los entrega.
set -eu
pub="$1"; out="$2"
case "$pub" in
  *[!0-9a-f]* | "") echo "clave pública no válida: $pub" >&2; exit 1 ;;
esac
[ "${#pub}" -eq 64 ] || { echo "la clave pública debe tener 64 caracteres" >&2; exit 1; }
mkdir -p "$out"; out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

target=$(cargo metadata --no-deps --format-version 1 |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s' \
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
  "--remap-path-prefix=$target=/target" "--remap-path-prefix=$PWD=/crypton")
export CARGO_ENCODED_RUSTFLAGS
CRYPTON_RELEASE_PUBKEY="$pub" cargo build --release --locked -p crypton-cli -p crypton-desktop

for f in crypton crypton-desktop; do
  python3 scripts/comprobar-binarios.py "$target/release/$f" ||
    { echo "$f no supera la revisión: no se entrega" >&2; exit 1; }
  cp "$target/release/$f" "$out/"
done
cd "$out"
sha256sum crypton crypton-desktop | tee SHA256SUMS.txt
./crypton --version
