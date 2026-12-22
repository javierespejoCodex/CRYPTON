# Fuzzing de CRYPTON

Objetivos de [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer + AddressSanitizer)
sobre todo lo que CRYPTON lee de fuentes no confiables. Estrategia: [ADR-0010](../docs/adr/0010-pruebas-y-fuzzing.md).

| Objetivo | Entrada | Propiedad comprobada |
|---|---|---|
| `crp_header` | bytes arbitrarios | la cabecera nunca provoca pánico; si se acepta, se vuelve a leer igual |
| `crp_decrypt` | bytes arbitrarios, con las claves de los vectores | nunca hay pánico; con esas claves solo se aceptan los tres vectores originales (aceptar otro sería una falsificación) |
| `identity_document` | JSON arbitrario | nunca hay pánico; un documento aceptado conserva su huella al reserializarlo |
| `revocation_record` | JSON arbitrario | nunca hay pánico; ninguna revocación sin la clave privada se acepta |
| `revocation_list` | JSON arbitrario | nunca hay pánico; ninguna lista sin la clave del emisor se acepta, ni siquiera sustituyendo el emisor |
| `release_manifest` | manifiesto y firma del medio portable | nunca hay pánico; un manifiesto válido cumple `min_version ≤ version`; ninguna firma sin la clave de publicación se acepta |
| `message` | bytes arbitrarios como tarjeta, sobre y cuerpo de mensaje | nunca hay pánico; un cuerpo aceptado se vuelve a escribir igual; ninguna tarjeta sin la clave del emisor se acepta |

El corpus semilla (`corpus/`) contiene los vectores de interoperabilidad y documentos válidos de
una identidad de prueba.

## Ejecutar

```powershell
rustup toolchain install nightly
cargo install cargo-fuzz
$env:RUSTFLAGS = '--cfg curve25519_dalek_backend="serial"'   # ver RUSTSEC-2026-0620
cargo +nightly fuzz run crp_decrypt -- -max_total_time=300
```

Con nightly, `curve25519-dalek` 4 puede elegir en tiempo de ejecución el backend AVX-512, que
tiene un fallo conocido (RUSTSEC-2026-0620); por eso se fija el backend serie.

En Windows (MSVC), la carpeta de la DLL de AddressSanitizer debe estar en el `PATH`, por ejemplo
`...\VC\Tools\MSVC\<versión>\bin\Hostx64\x64`. Si no, el proceso termina con
`STATUS_DLL_NOT_FOUND`.

Los fallos se guardan en `artifacts/<objetivo>/`. Para reproducir uno:
`cargo +nightly fuzz run <objetivo> artifacts/<objetivo>/<archivo>`.
