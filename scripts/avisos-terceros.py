#!/usr/bin/env python3
"""Genera AVISOS-DE-TERCEROS.txt: bibliotecas incluidas en los programas y sus licencias.

Uso: python scripts/avisos-terceros.py   (con las dependencias ya descargadas)
Repítelo cuando cambie Cargo.lock. No usa la red.
"""
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ["x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
APPS = ["-p", "crypton-cli", "-p", "crypton-desktop"]
NAMES = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense|ofl|ufl)", re.I)


def cargo(*args):
    return subprocess.run(["cargo", *args], cwd=ROOT, check=True, capture_output=True,
                          encoding="utf-8").stdout


def texts(folder):
    """Archivos de licencia de un paquete, incluidos los de sus tipografías."""
    for f in sorted(folder.rglob("*")):
        depth = len(f.relative_to(folder).parts)
        in_dir = any(re.match(r"licen[cs]es?$", p, re.I) for p in f.relative_to(folder).parts[:-1])
        if not f.is_file() or f.suffix in {".rs", ".py", ".html", ".json"} or f.stat().st_size > 200_000:
            continue
        if (depth <= 3 and NAMES.match(f.name)) or in_dir:
            yield f.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip()


def main():
    used = set()
    for t in TARGETS:
        out = cargo("tree", "--locked", *APPS, "-e", "normal", "--target", t, "--prefix", "none",
                    "--no-dedupe", "-f", "{p}")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 1:
                used.add((parts[0], parts[1].lstrip("v")))
    meta = json.loads(cargo("metadata", "--locked", "--format-version", "1"))
    pkgs = sorted((p for p in meta["packages"] if p["source"] and (p["name"], p["version"]) in used),
                  key=lambda p: (p["name"], p["version"]))
    by_text, missing = {}, []
    for p in pkgs:
        name = f"{p['name']} {p['version']}"
        found = list(dict.fromkeys(texts(Path(p["manifest_path"]).parent)))
        for x in found:
            by_text.setdefault(x, []).append(name)
        if not found:
            missing.append(name)
    out = ["AVISOS DE TERCEROS",
           "",
           "CRYPTON incluye las bibliotecas de esta lista. Cada una conserva su autoría y su licencia;",
           "la licencia de CRYPTON no las modifica. Cuando una biblioteca ofrece varias licencias, CRYPTON",
           "usa la permisiva (MIT, Apache-2.0 o equivalente). También incluye la biblioteca estándar de",
           "Rust (https://www.rust-lang.org), con licencia MIT o Apache-2.0.",
           "",
           "El código fuente de cada versión está en https://crates.io/crates/<nombre>/<versión>,",
           "incluido el de option-ext (MPL-2.0), que se usa sin modificar.",
           "",
           "Generado con scripts/avisos-terceros.py.",
           "", "=" * 78, "BIBLIOTECAS", "=" * 78, ""]
    for p in pkgs:
        authors = ", ".join(re.sub(r"\s*<[^>]*>", "", a) for a in p["authors"])
        out.append(f"{p['name']} {p['version']} — {p['license'] or 'ver su texto'}"
                   + (f" — {authors}" if authors else "")
                   + (f" — {p['repository']}" if p["repository"] else ""))
    if missing:
        out += ["", "Estas no traen el texto de la licencia en su paquete; se aplican los textos generales de su",
                "licencia, reproducidos más abajo: " + ", ".join(missing) + "."]
    out += ["", "=" * 78, "TEXTOS DE LAS LICENCIAS", "=" * 78]
    for x, names in sorted(by_text.items(), key=lambda kv: (-len(kv[1]), kv[1][0])):
        out += ["", "-" * 78, "Se aplica a: " + ", ".join(names), "-" * 78, "", x]
    (ROOT / "AVISOS-DE-TERCEROS.txt").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(pkgs)} bibliotecas, {len(by_text)} textos, sin texto propio: {len(missing)}")
    for p in pkgs:
        if f"{p['name']} {p['version']}" in missing:
            print("  ", p["name"], p["version"], p["license"])


main()
