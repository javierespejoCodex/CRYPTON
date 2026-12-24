#!/usr/bin/env python3
"""Busca en el repositorio secretos, datos personales y GitHub Actions inseguras.

Uso: python scripts/comprobar-repositorio.py [--historial]

Con `--historial` revisa también todos los cambios guardados en Git. De lo que
encuentra dice dónde está, nunca qué es.
"""

import re
import subprocess
import sys

SECRETS = {
    "clave privada de publicación": r"crypton-release-key/v1(?:\\n|\s)+[0-9a-f]{64}",
    "archivo de clave": r"crypton-keyfile/v1(?:\\n|\s)+[0-9a-f]{64}",
    "clave privada PEM": r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{16}",
    "token de GitHub": r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60})",
    "clave de un servicio": r"\b(?:AKIA[0-9A-Z]{16}|AIza[\w-]{35}|sk-[A-Za-z0-9_-]{32}|xox[abpr]-[\w-]{20})",
    "carpeta personal": r"[A-Za-z]:[\\/]+Users[\\/]+(?!runneradmin|Public|<|\.\.\.|…)[A-Za-z]|/home/(?!runner\b|<|\.\.\.|…)[a-z]\w*/",
}
SECRETS = {k: re.compile(v) for k, v in SECRETS.items()}
FORBIDDEN = re.compile(
    r"\.(?:key|pem|pfx|p12|env|exe|dll|so)$|(?:^|/)(?:keystore|auth-state)\.json$", re.I
)
# Contenedores: solo los de prueba, hechos con claves de prueba.
CONTAINER = re.compile(r"^(?!fuzz/corpus/|crates/[\w-]+/tests/vectors/).*\.crp$", re.I)
PINNED = re.compile(r"uses:\s*[\w.-]+/[\w./-]+@[0-9a-f]{40}\b")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def text(data):
    return data.decode("utf-8", "replace")


def workflow(name, body):
    if not re.search(r"^permissions:\n  contents: read$", body, re.M):
        yield f"{name}: faltan permisos mínimos (permissions: contents: read)"
    if re.search(r"^\s*[\w-]+:\s*write\b", body, re.M):
        yield f"{name}: pide permisos de escritura"
    if "pull_request_target" in body:
        yield f"{name}: usa pull_request_target"
    for n, line in enumerate(body.split("\n"), 1):
        if "uses:" in line and not PINNED.search(line):
            yield f"{name}:{n}: acción sin fijar por su huella completa"
        # Dentro de `env` de un paso (10 espacios o más), no de un trabajo entero.
        if "secrets." in line and len(line) - len(line.lstrip()) < 10:
            yield f"{name}:{n}: secreto visible para el trabajo entero"
    checkouts = len(re.findall(r"uses: actions/checkout@", body))
    if body.count("persist-credentials: false") < checkouts:
        yield f"{name}: checkout deja la credencial de GitHub en el disco"


def current():
    for name in text(git("ls-files", "-z")).split("\0"):
        if not name:
            continue
        if FORBIDDEN.search(name) or CONTAINER.search(name):
            yield f"{name}: este tipo de archivo no debe publicarse"
        try:
            with open(name, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            continue
        if b"\0" in data[:8000]:
            continue
        body = text(data).replace("\r\n", "\n")
        for what, pattern in SECRETS.items():
            for m in pattern.finditer(body):
                yield f"{name}:{body.count(chr(10), 0, m.start()) + 1}: {what}"
        if name.startswith(".github/workflows/"):
            yield from workflow(name, body)


def history():
    commit = "?"
    for line in text(git("log", "-p", "--all", "--no-color", "--format=commit %h")).split("\n"):
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith("+"):
            for what, pattern in SECRETS.items():
                if pattern.search(line):
                    yield f"cambio {commit}: {what}"


def main():
    found = list(current())
    if "--historial" in sys.argv[1:]:
        found += sorted(set(history()))
    for f in found:
        print(f"- {f}")
    print(f"{len(found)} problemas" if found else "Sin problemas.")
    sys.exit(bool(found))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
