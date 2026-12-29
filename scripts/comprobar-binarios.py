#!/usr/bin/env python3
"""Revisa los programas ya compilados antes de publicarlos.

Uso: python scripts/comprobar-binarios.py <programa> [<programa>...]

Falla si llevan dentro carpetas personales de quien los compiló, una clave
privada o si les falta alguna protección del sistema operativo. No ejecuta nada
y no muestra el contenido de lo que encuentra, solo cuántas veces aparece.
"""

import os
import re
import struct
import sys

# Carpetas personales de Windows, Linux y macOS, en ASCII o UTF-16. Las de los
# equipos de GitHub (runneradmin, runner) no son de nadie.
PERSONAL = [
    re.compile(rb"[A-Za-z]:[\\/]+Users[\\/]+(?!runneradmin)[\w.-]", re.I),
    re.compile(rb"/(?:home|Users)/(?!runner/)[a-z_][\w.-]*/"),
    re.compile(rb"U\0s\0e\0r\0s\0\\\0(?!r\0u\0n\0n\0e\0r\0)\w\0", re.I),
]
# El nombre del formato puede estar; seguido de la clave, no.
PRIVATE_KEY = re.compile(rb"crypton-(?:release-key|keyfile)/v1\r?\n[0-9a-f]{64}")
PEM = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{16}")

SYSTEM32_ONLY = 0x800


def leaks(data):
    n = sum(len(p.findall(data)) for p in PERSONAL)
    home = os.path.expanduser("~")
    for h in {home, home.replace("\\", "/")}:
        if len(h) > 5 and "runner" not in h:
            n = max(n, data.count(h.encode()))
    if n:
        yield f"{n} rutas de carpetas personales"
    if PRIVATE_KEY.search(data) or PEM.search(data):
        yield "parece contener una clave privada"


def check_pe(d):
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    sections, opt_size = struct.unpack_from("<H12xH", d, pe + 6)
    opt = pe + 24
    if struct.unpack_from("<H", d, opt)[0] != 0x20B:
        yield "no es un programa de 64 bits"
        return
    flags = struct.unpack_from("<H", d, opt + 70)[0]
    for bit, name in [
        (0x20, "ASLR de alta entropía"),
        (0x40, "ASLR"),
        (0x100, "memoria no ejecutable (DEP)"),
        (0x4000, "Control Flow Guard"),
    ]:
        if not flags & bit:
            yield f"falta {name}"

    table = [
        struct.unpack_from("<8xIIII", d, opt + opt_size + 40 * i)
        for i in range(sections)
    ]

    def at(rva):
        for vsize, va, size, raw in table:
            if va <= rva < va + max(vsize, size):
                return rva - va + raw
        raise ValueError("dirección fuera del programa")

    def directory(i):
        return struct.unpack_from("<II", d, opt + 112 + 8 * i)

    # Entrada 20 del directorio de depuración, primer indicador (solo x86-64).
    debug, size = directory(6)
    entries = [struct.unpack_from("<12xIII", d, at(debug) + 28 * i) for i in range(size // 28)]
    shadow = any(
        kind == 20 and struct.unpack_from("<I", d, at(rva))[0] & 1 for kind, _, rva in entries
    )
    if struct.unpack_from("<H", d, pe + 4)[0] == 0x8664 and not shadow:
        yield "falta la pila sombra del procesador (/CETCOMPAT)"

    config = directory(10)[0]
    load = struct.unpack_from("<H", d, at(config) + 78)[0] if config else 0
    if load != SYSTEM32_ONLY:
        yield "buscaría las DLL en su propia carpeta (falta /DEPENDENTLOADFLAG:0x800)"

    if b"urn:schemas-microsoft-com:asm.v1" not in d:
        yield "sin manifiesto propio: obedecería uno ajeno puesto a su lado"

    imports = directory(1)[0]
    pos = at(imports) if imports else None
    while pos is not None:
        name = struct.unpack_from("<12xI", d, pos)[0]
        if not name:
            break
        start = at(name)
        dll = d[start : d.index(b"\0", start)].decode("ascii", "replace")
        if re.match(r"(vcruntime|msvcp|ucrtbased)", dll, re.I):
            yield f"necesita {dll}, que no está en todos los equipos"
        # Arrastran otras (CRYPTBASE, GLU32…) que Windows buscaría junto al programa.
        if dll.lower() in ("advapi32.dll", "opengl32.dll", "powrprof.dll", "wtsapi32.dll"):
            yield f"carga {dll} antes de comprobar su carpeta (falta /DELAYLOAD)"
        pos += 20


def check_elf(d):
    if struct.unpack_from("<H", d, 16)[0] != 3:
        yield "falta PIE"
    off = struct.unpack_from("<Q", d, 32)[0]
    count = struct.unpack_from("<H", d, 56)[0]
    heads = [struct.unpack_from("<IIQQQQQQ", d, off + 56 * i) for i in range(count)]
    dyn = {}
    for h in heads:
        if h[0] == 2:
            pos = h[2]
            while pos < h[2] + h[5]:
                tag, value = struct.unpack_from("<qQ", d, pos)
                pos += 16
                if tag == 0:
                    break
                dyn[tag] = value
    stack = [h for h in heads if h[0] == 0x6474E551]
    if not stack or stack[0][1] & 1:
        yield "pila ejecutable"
    if any(h[0] == 1 and h[1] & 3 == 3 for h in heads):
        yield "memoria escribible y ejecutable a la vez"
    now = 24 in dyn or dyn.get(30, 0) & 8 or dyn.get(0x6FFFFFFB, 0) & 1
    if not any(h[0] == 0x6474E552 for h in heads) or not now:
        yield "falta RELRO completo"
    if 15 in dyn or 29 in dyn:
        yield "busca bibliotecas en una carpeta propia (RPATH)"


def problems(path):
    with open(path, "rb") as f:
        d = f.read()
    yield from leaks(d)
    if d[:2] == b"MZ":
        yield from check_pe(d)
    elif d[:4] == b"\x7fELF":
        yield from check_elf(d)
    else:
        yield "no es un programa de Windows ni de Linux"


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    bad = False
    for path in sys.argv[1:]:
        found = list(problems(path))
        bad |= bool(found)
        print(f"{path}: {'MAL' if found else 'bien'}")
        for p in found:
            print(f"  - {p}")
    sys.exit(bad)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
