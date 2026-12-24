# ADR-0014: Medio portable con manifiesto firmado, anti-rollback y segundo factor por archivo
Estado: aceptada
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

## Contexto
La etapa 2 (CRYPTON USB Portable, memoria cap. 11) pide:
* ejecutarse desde una memoria USB en Windows y Linux, sin instalación permanente (RNF-15);
* operar sin Internet;
* mantener protegidas las claves privadas y gestionar credenciales independientes del medio;
* comprobar la integridad del propio software antes de operar (SC-02, ST-04, ST-05);
* actualizar y restaurar el software solo con paquetes firmados y sin *rollback* (RF-10, RF-12,
  RNF-09, SC-05, ST-11, ST-12);
* firmar los artefactos publicados (RNF-16).

La memoria advierte que «un USB convencional no es una raíz de confianza». La seguridad se apoya
en credenciales y claves independientes del medio. La posesión del USB no debe bastar.

D-03 (alternativa A, credencial y segundo factor; o B, token separado) se decide en esta etapa.
La memoria recomienda prototipar A y evaluar B sin cambiar el formato.

## Decisión
**Estructura del medio** (`docs/specs/portable-v1.md`):

```
CRYPTON/
  CRYPTON.portable                marcador y estado anti-rollback
  bin/<so>-<arquitectura>/        binarios     ┐ software: todo lo que hay
  docs/                           guía         ┘ aquí figura en el manifiesto
  manifest/manifest.json          versión, versión mínima, SHA-256 de cada archivo
  manifest/manifest.sig           Ed25519 de la clave de publicación
  keystore/ identities/ containers/ recovery/   datos: una instalación no los toca
```

**Detección.** Un ejecutable está en un medio si encuentra `CRYPTON.portable` subiendo como
mucho tres carpetas. En ese caso:
* el perfil por defecto es `portable`;
* los datos van a `keystore/` del medio;
* no escribe nada en el equipo anfitrión.

**Integridad al arrancar (SC-02).** La CLI y la app de escritorio comprueban, antes de nada:
* la firma del manifiesto, con la clave pública de publicación incluida al compilar
  (`CRYPTON_RELEASE_PUBKEY`);
* el SHA-256 y el tamaño de cada archivo de software;
* que el programa en ejecución figura en el manifiesto y es de la versión declarada;
* que esa versión no es inferior a la mínima registrada en el medio.

Si algo falla, el programa no abre claves. Solo permite diagnosticar (`medium verify`, `info`) y
reparar (código de salida 8). Los archivos que no figuran en el manifiesto se avisan, sin
bloquear (ST-05), salvo dentro de `bin/`: Windows busca ahí las DLL antes que en el sistema, así que uno
ajeno podría ejecutarse con el programa y **bloquea** (cambio de la 1.1.1; se toleran `Thumbs.db`,
`desktop.ini`, `.DS_Store` y `._*`). `install` y `repair` tampoco siguen: no borran lo que no conocen.

**Instalación, actualización y reparación (CU-12, CU-13, CU-14).** `medium install` acepta un
paquete solo si cumple todo esto:
* está íntegro;
* lo firma la clave de confianza;
* su versión es mayor que la instalada (o igual, con `medium repair`);
* su versión no es menor que la mínima registrada.

El proceso:
* Copia cada archivo junto a su destino y lo comprueba antes de sustituir nada.
* Sustituye por renombrado. Esto funciona aunque el ejecutable esté en uso en Windows.
* Escribe el manifiesto al final y vuelve a verificar el medio.
* Guarda una copia firmada en `recovery/<versión>/`, con la que `medium repair` (o un paquete de la misma versión, con `--from`) reinstala sin
  conexión.

**Anti-rollback.** El marcador guarda la mayor `min_version` instalada. El publicador sube
`min_version` para revocar versiones vulnerables. Desde entonces el medio las rechaza aunque
alguien copie a mano su manifiesto y sus binarios.

**Clave de publicación.**
* `crypton-release` la crea, arma el medio y firma el manifiesto.
* `scripts/package-portable.ps1` y `.sh` compilan con la clave pública incluida.
* La clave privada se guarda fuera de línea. Su compromiso invalida el modelo (SC-05).

**Segundo factor: alternativa A de D-03.** Una cuenta puede exigir un *archivo de clave*: 32
bytes aleatorios guardados fuera del medio (otro USB, el móvil).
* La clave de la cuenta pasa a ser HKDF-SHA-256(Argon2id(credencial), archivo).
* Sin el archivo, la cuenta no se abre, aunque se conozca la credencial.
* Con otro archivo, el fallo es idéntico al de una credencial incorrecta (CU-07 2a).
* El medio no guarda ningún dato del archivo, salvo que la cuenta lo exige.
* Lo activa el titular con su propia credencial (`credential key-file create`). El administrador
  no lo conoce.
* La CLI y la app se niegan a crearlo dentro del medio.

El formato admite la alternativa B sin cambios: `Account.factor` identifica el tipo de segundo
factor y la derivación depende de él.

## Alternativas consideradas
* **Confiar en el medio (sin manifiesto).** La memoria lo descarta: el ejecutable se puede copiar
  y alterar.
* **Firmar cada binario con Authenticode o similar.** Depende del sistema operativo y de una
  autoridad externa. No cubre Linux ni la documentación, ni impide el *rollback*. Es compatible
  con esta decisión y se puede añadir.
* **Comprobar solo resúmenes, sin firma.** Cualquiera recalcula los resúmenes. Se mantiene solo
  como modo degradado de las compilaciones de desarrollo, que no incluyen clave, y se avisa
  siempre.
* **Guardar el estado anti-rollback en el anfitrión.** Viola RNF-15 y no viaja con el medio.
* **Segundo factor con TOTP.** Necesita un secreto compartido guardado en el medio para
  verificarlo. Quien tenga el medio lo puede extraer, así que no añade nada frente al robo.
* **Alternativa B (token criptográfico).** Es la arquitectura objetivo de la memoria. Queda para
  la evaluación de D-03 con hardware real (etapas 5–6).

## Consecuencias
* El software de un medio se comprueba antes de usarse, se actualiza solo hacia delante y se
  repara sin conexión desde su propia copia firmada.
* **Límite fundamental.** Un binario alterado puede saltarse su propia comprobación. La
  verificación al arrancar detecta alteraciones accidentales o torpes. Frente a un atacante, el
  medio debe verificarse desde una copia de confianza:
  `crypton medium verify --root <medio> --pubkey <clave>`. Esto figura en el modelo de amenazas.
* Las compilaciones sin `CRYPTON_RELEASE_PUBKEY` (desarrollo) solo comprueban resúmenes y lo
  avisan en cada ejecución.
* Quien tenga la clave de publicación puede publicar software que todos los medios aceptarán. Su
  custodia es un riesgo organizativo (SC-05).
* Con archivo de clave, perderlo equivale a perder la cuenta. Otra cuenta de administrador o una
  copia de seguridad sin el factor son la vía de recuperación, documentada en la guía.
* `keystore.json` gana el campo opcional `factor` en cada cuenta. Los almacenes existentes no
  cambian.
* La API (`crypton-api`) pasa a depender de `crypton-update` y `crypton-platform` para exponer
  `portable::*`. El núcleo no depende de ellos.

## Pendiente
* **D-03.** Cerrada como decisión de alcance provisional por [ADR-0015](0015-autorizacion-alternativa-a.md): A ahora; B pospuesta hasta definir los requisitos del token.
* Medición de rastros en el anfitrión: hecha en Windows sin administrador
  ([informe](../measurements/2026-12-22-rastros-windows.md), `scripts/rastros-anfitrion.ps1`).
  Falta repetirla como administrador, en Linux y con una memoria USB real.
* Decidir si se añade la firma de código del sistema operativo (Authenticode) a los binarios:
  preparada en el CI, falta el certificado ([firma-de-codigo.md](../revision/firma-de-codigo.md)).
