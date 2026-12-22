"""Comprueba los modelos de los mensajes con ProVerif 2.05.

    python comprobar.py RUTA/proverif

Primero, que cada propiedad se demuestra. Después, que el modelo sabe ver un
fallo: se estropea el diseño de varias formas y cada una debe hacer perder la
propiedad que protege.
"""

import pathlib
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
LIMIT = 40  # segundos por ejecución; lo normal es menos de uno
THEFT = "robo.pv"
FORWARD = "secreto-adelantado.pv"

# Resultado esperado de cada consulta, en orden. Las que preguntan si se llega
# al final deben dar «false»: significa que sí se llega.
EXPECTED = {
    THEFT: ["true", "true", "true", "false", "false"],
    FORWARD: ["true", "false"],
}
SECRECY, AUTHENTICATION, RECEIPT = 0, 1, 2

# Nombre, modelo, propiedad que debe perderse y cambios.
BROKEN = [
    ("Al abrir vale la firma de cualquiera", THEFT, AUTHENTICATION, [
        ("crp_open_signed(inner, one, vA)", "crp_open_signed(inner, one, signer)"),
        ("  let envelope(=pub(one), inner) =", "  in(c, signer: spk);\n  let envelope(=pub(one), inner) ="),
    ]),
    ("Las tarjetas no van firmadas", THEFT, SECRECY, [
        ("if verify(cardsig, card(B, A, k), vB) then", ""),
    ]),
    ("Se cifra solo para la clave de identidad", THEFT, SECRECY, [
        ("crp_signed(k, message(A, B, k, pub(reply), secret_text)",
         "crp_signed(pB, message(A, B, k, pub(reply), secret_text)"),
        ("crp_open_signed(inner, one, vA)", "crp_open_signed(inner, dB, vA)"),
    ]),
    ("Se cifra solo para la clave de un solo uso", THEFT, SECRECY, [
        ("event Secret(A, B, k, secret_text);\n    out(c, enc(envelope(k, inner), pB, r3));",
         "event Secret(A, B, k, secret_text);\n    out(c, envelope(k, inner));"),
        ("let envelope(=pub(one), inner) = dec(x, dB) in",
         "let envelope(=pub(one), inner) = x in"),
    ]),
    ("En el acuse vale la firma de cualquiera", THEFT, RECEIPT, [
        ("crp_open_signed(ackc, reply, vB)", "crp_open_signed(ackc, reply, signer)"),
        ("    in(c, x: bitstring);\n    let envelope(=pub(reply)",
         "    in(c, signer: spk);\n    in(c, x: bitstring);\n    let envelope(=pub(reply)"),
    ]),
    ("La clave de un solo uso sirve varias veces", THEFT, AUTHENTICATION, [
        ("( Open(B, sB, dB, A, one)\n", "( !Open(B, sB, dB, A, one)\n"),
    ]),
    ("La clave usada no se borra", FORWARD, SECRECY, [
        ("Open(B, sB, dB, A, one) (*@DELETED*)",
         "(Open(B, sB, dB, A, one) | (phase 1; out(c, one)))"),
    ]),
]


def run(proverif, model, changes=(), only=None):
    """Devuelve el resultado de cada consulta (o solo de `only`): true, false o unknown."""
    library = (HERE / "mensajes.pvl").read_text(encoding="utf-8")
    source = (HERE / model).read_text(encoding="utf-8")
    for old, new in changes:
        if library.count(old) + source.count(old) != 1:
            sys.exit(f"{model}: ya no aparece una sola vez: {old!r}")
        library, source = library.replace(old, new), source.replace(old, new)
    if only is not None:
        for number, query in enumerate(re.findall(r"^query .*?\.$", source, re.S | re.M)):
            if number != only:
                source = source.replace(query, "", 1)
    with tempfile.TemporaryDirectory() as folder:
        lib, main = pathlib.Path(folder, "lib.pvl"), pathlib.Path(folder, "main.pv")
        lib.write_text(library, encoding="utf-8")
        main.write_text(source, encoding="utf-8")
        try:
            done = subprocess.run([proverif, "-lib", str(lib), str(main)],
                                  capture_output=True, timeout=LIMIT)
        except subprocess.TimeoutExpired:
            return ["timeout"]
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    results = [line for line in lines if line.startswith("RESULT ") and not line.startswith("RESULT (")]
    if not results:
        sys.exit(f"{model}: ProVerif no dio resultados:\n" + "\n".join(lines[-5:]))
    return ["true" if line.endswith("is true.") else
            "false" if line.endswith("is false.") else "unknown" for line in results]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    proverif, ok = sys.argv[1], True
    with ThreadPoolExecutor(3) as pool:
        designs = pool.map(lambda model: run(proverif, model), EXPECTED)
        for (model, expected), got in zip(EXPECTED.items(), designs):
            good = got == expected
            ok &= good
            print("OK   " if good else "FALLO", model, got)
        broken = pool.map(lambda case: run(proverif, case[1], case[3], case[2]), BROKEN)
        for (name, _, _, _), got in zip(BROKEN, broken):
            # «false» es un ataque completo; «unknown», que ya no se demuestra.
            seen = got in (["false"], ["unknown"])
            ok &= seen
            print("OK   " if seen else "FALLO", "roto a propósito:", name, got)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
