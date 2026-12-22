#!/usr/bin/env bash
# Medición de rastros en el anfitrión Linux (R13, ADR-0014). Equivalente de
# rastros-anfitrion.ps1.
#
# Uso: rastros-anfitrion.sh <medio recién armado> <informe.md> [segundos de la app]
#
# Hace una sesión completa desde el medio con valores de prueba únicos y busca,
# fuera del medio, archivos nuevos o modificados en $HOME, /tmp, /var/tmp y
# $XDG_RUNTIME_DIR que mencionen CRYPTON o contengan el contenido en claro, el
# nombre del archivo, la credencial o la ruta del medio. Revisa además el
# historial del intérprete, los archivos recientes de GTK, la caché de
# sombreadores de Mesa, el diario del sistema y los volcados.
# La aplicación de escritorio solo se prueba si hay pantalla o xvfb-run.
#
# RASTROS_EXCLUIR: expresión regular de rutas que no cuentan (p. ej. las del propio
# ejecutor del CI, que registra las órdenes de cada paso).
set -euo pipefail

medium=$(cd "$1" && pwd)
report=$2
desktop_seconds=${3:-8}

plat="linux-$(uname -m)"
cli="$medium/bin/$plat/crypton"
gui="$medium/bin/$plat/crypton-desktop"
[ -f "$medium/CRYPTON.portable" ] || { echo "$medium no es un medio CRYPTON" >&2; exit 1; }
[ ! -f "$medium/keystore/keystore.json" ] || { echo "el medio ya tiene almacén: usa uno recién armado" >&2; exit 1; }

tag=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
marker="MARCADOR-FORENSE-$tag"
credential="credencial-forense-$tag"
file_name="informe-forense-$tag.txt"
work="$medium/containers/trabajo-$tag"
mkdir -p "$work"

roots=("$HOME" /tmp /var/tmp)
[ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "$XDG_RUNTIME_DIR" ] && roots+=("$XDG_RUNTIME_DIR")

hist_files=("$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.local/share/fish/fish_history")
hist_before=0
for h in "${hist_files[@]}"; do [ -f "$h" ] && hist_before=$((hist_before + $(grep -ci crypton "$h" || true))); done

stamp=$(mktemp "${TMPDIR:-/tmp}/rastros-inicio.XXXXXX")
sleep 1
start_iso=$(date -u '+%Y-%m-%d %H:%M:%S')
t0=$(date +%s)

# --- Sesión completa desde el medio ------------------------------------------
run() { printf '%s\n' "$credential" | "$cli" "$@" >/dev/null 2>&1 || { echo "crypton $* falló" >&2; exit 1; }; }
echo "Sesión desde el medio…"
printf '%s contenido confidencial de prueba\n' "$marker" > "$work/$file_name"
(
  cd "$work"
  run init --credential-stdin
  run identity create --name Forense --credential-stdin
  run encrypt --to Forense --sign-as Forense --credential-stdin "$file_name"
  run verify --credential-stdin "$file_name.crp"
  run decrypt --credential-stdin -o "descifrado-$file_name" "$file_name.crp"
  run backup --credential-stdin -o "copia-$tag.json"
  run diagnose --credential-stdin
  "$cli" inspect "$file_name.crp" >/dev/null
  "$cli" medium verify >/dev/null
)

desktop="no probada (sin pantalla ni xvfb-run)"
launcher=()
if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then launcher=(); desktop="probada ($desktop_seconds s)"
elif command -v xvfb-run >/dev/null 2>&1; then launcher=(xvfb-run -a); desktop="probada con xvfb ($desktop_seconds s)"; fi
if [ "$desktop" != "no probada (sin pantalla ni xvfb-run)" ]; then
  echo "Aplicación de escritorio…"
  code=0
  timeout -s KILL "$desktop_seconds" "${launcher[@]}" "$gui" >/dev/null 2>&1 || code=$?
  # 137 = la cortó timeout: estuvo abierta todo el tiempo.
  [ "$code" -eq 137 ] || desktop="$desktop, pero terminó antes por sí sola (código $code)"
fi
sleep 1
duration=$(( $(date +%s) - t0 ))

# --- Búsqueda de rastros -------------------------------------------------------
echo "Buscando cambios…"
changed=$(mktemp)
for r in "${roots[@]}"; do
  find "$r" -xdev \( -path "$medium" -o -path "$medium/*" \) -prune -o -type f -newer "$stamp" -print 2>/dev/null
done | grep -v -F -x "$stamp" | { if [ -n "${RASTROS_EXCLUIR:-}" ]; then grep -vE "$RASTROS_EXCLUIR"; else cat; fi; } | sort -u > "$changed" || true
total=$(wc -l < "$changed")

by_name=$(grep -ci crypton "$changed" || true)
needles=$(mktemp)
printf '%s\n' "$marker" "$file_name" "$credential" "$medium" > "$needles"
by_content=$(mktemp)
while IFS= read -r f; do
  if grep -qiF -f "$needles" -- "$f" 2>/dev/null; then echo "$f" >> "$by_content"; fi
done < "$changed"
content_hits=$(wc -l < "$by_content")

hist_after=0
for h in "${hist_files[@]}"; do [ -f "$h" ] && hist_after=$((hist_after + $(grep -ci crypton "$h" || true))); done
recent=0
[ -f "$HOME/.local/share/recently-used.xbel" ] && recent=$(grep -ciE "crypton|forense-$tag" "$HOME/.local/share/recently-used.xbel" || true)
mesa=$(grep -c "/mesa_shader_cache\|/\.cache/nvidia" "$changed" || true)
if journalctl -q --since "$start_iso" >/dev/null 2>&1; then
  journal=$(journalctl -q --since "$start_iso" 2>/dev/null | grep -ciE "crypton|$tag" || true)
else
  journal="no medible: sin permiso para leer el diario"
fi
dumps=0
for d in /var/crash /var/lib/systemd/coredump; do
  [ -r "$d" ] && dumps=$((dumps + $(find "$d" -newer "$stamp" -iname '*crypton*' 2>/dev/null | wc -l)))
done
other=$((total - content_hits))

mask() { sed -e "s|$HOME|~|g" -e "s|$medium|<medio>|g"; }
version=$("$cli" --version)
os=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr)

{
  echo "# Rastros en el anfitrión: Linux $(uname -m) ($(date -u +%F))"
  echo
  echo "Medición R13 (ADR-0014) con \`scripts/rastros-anfitrion.sh\`. $version desde un medio"
  echo "portable armado y firmado; sistema: $os."
  echo
  echo "Sesión: crear almacén, crear identidad, cifrar y firmar, verificar, descifrar, copia de"
  echo "seguridad, diagnóstico, inspección y verificación del medio. Aplicación de escritorio:"
  echo "$desktop. Duración: $duration s."
  echo
  echo "| Comprobación | Resultado |"
  echo "|---|---|"
  echo "| Archivos con «crypton» en la ruta, fuera del medio | $by_name |"
  echo "| Archivos fuera del medio con el contenido en claro, su nombre, la credencial o la ruta del medio | $content_hits |"
  echo "| Líneas nuevas con «crypton» en el historial del intérprete | $((hist_after - hist_before)) |"
  echo "| Archivos recientes de GTK que nombran CRYPTON o el archivo | $recent |"
  echo "| Caché de sombreadores de Mesa o NVIDIA modificada | $mesa |"
  echo "| Diario del sistema que nombra CRYPTON | $journal |"
  echo "| Volcados de memoria de CRYPTON | $dumps |"
  echo "| Otros archivos modificados durante la sesión (otros programas; no se listan) | $other |"
  if [ "$content_hits" -gt 0 ]; then
    echo; echo "## Archivos con datos de la sesión"; echo
    mask < "$by_content" | sed 's/^/* `/; s/$/`/'
  fi
} > "$report"

rm -f "$stamp" "$changed" "$needles" "$by_content"
echo "Informe: $report"
