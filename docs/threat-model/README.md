# Modelo de amenazas y límites de CRYPTON 0.1

Resumen operativo del modelo de la memoria técnica (cap. 8–9) aplicado a esta versión.

## Qué protege

| Amenaza | Protección en 0.1 | Prueba |
|---|---|---|
| Robo o copia del directorio de datos / USB | Claves privadas selladas con una KEK derivada por Argon2id de la credencial; la KEK nunca se escribe | ST-01, ST-03 |
| Adivinar la credencial en la aplicación | Espera creciente tras 3 fallos | ST-02 |
| Manipulación del contenedor | Cabecera con HMAC; bloques AEAD con índice y marca de último bloque en el nonce | ST-06…ST-09 |
| Salida parcial tras un fallo | Escritura en temporal y publicación atómica solo tras verificar todo | IT |
| Secretos en registros o temporales | Tipo `Secret` sin `Display`/`Debug` útil; registro estructurado sin rutas ni contenido | ST-10 |
| Suplantación de identidad en documentos | Autofirma Ed25519 y huella ligada a las claves | IT |
| Uso de identidad revocada | Revocación firmada y estado absorbente. Nunca se cifra hacia ella; una identidad comprometida o dada de baja tampoco descifra | ST-13 |
| Pérdida de claves o de la credencial (R08) | Copia sellada comprobable, certificado de revocación anticipado y rotación con sucesora firmada (ADR-0011) | IT |
| Credencial expuesta | Cambio de credencial con nueva KEK y nuevo sellado de todas las claves | IT |
| Suplantación del remitente | Firma Ed25519 opcional de cabecera y bloques, cifrada y ligada al contenedor (CRP 0.2) | IT, ST |
| Revocación falsificada | Debe estar firmada por la propia identidad | IT |

## Qué NO protege (límites explícitos)

* **Equipo anfitrión comprometido.** Malware con acceso a la memoria, al teclado o a los archivos
  puede capturar la credencial y el contenido en claro.
* **Ataque fuera de línea a la credencial.** Quien copie `keystore.json` puede probar
  credenciales sin el contador de intentos; solo le frena el coste de Argon2id. Usa credenciales
  largas. Un token independiente (alternativa B del USB, D-03) queda para la etapa 2.
* **Autenticidad del remitente.** La firma es opcional (CRP 0.2, ADR-0012). En un contenedor
  sin firma, el destinatario sabe que no se alteró *tras* cifrarse, pero no quién lo cifró:
  cualquiera con su documento público puede cifrarle archivos. `--require-signature` rechaza
  contenedores sin firma de confianza. La firma no tiene sello de tiempo ni sirve como prueba
  ante terceros.
* **Verificación de huellas.** Importar un documento autofirmado no prueba a quién pertenece:
  compara la huella con su titular por un canal independiente.
* **Identidades sustituidas.** Una identidad rotada (`superseded`) sigue descifrando lo antiguo.
  Si se sospecha compromiso hay que revocar como `compromised`, no rotar.
* **Certificados anticipados.** Quien obtenga uno puede revocar la identidad (denegación de
  servicio), aunque no suplantarla.
* **Copias tras cambiar la credencial.** Las copias anteriores siguen abriéndose con la credencial
  antigua; hay que destruirlas o rehacerlas.
* **Distribución de revocaciones.** Es manual (archivo offline). No hay antigüedad máxima de
  lista ni advertencia de lista obsoleta todavía (ST-14 pendiente).
* **Metadatos.** El tamaño aproximado del archivo, el número de destinatarios y una referencia
  estable de cada destinatario son visibles sin clave.
* **Interfaz gráfica.** Mientras la sesión de escritorio está activa, la credencial se guarda en
  memoria (en un `Secret`, borrado al bloquear). Además, el texto tecleado pasa por los búferes
  de egui y del sistema de ventanas, que no se pueden borrar desde CRYPTON.
* **Memoria.** Se borran los buffers sensibles cuando el lenguaje lo permite, pero no se impide
  el volcado a disco por el sistema (swap, hibernación).
* **Análisis físico, canales laterales y coerción**: fuera del alcance de esta etapa.
* **Algoritmos post-cuánticos**: no incluidos (D-02).

## Riesgos de la memoria tratados parcialmente

R01 (robo del USB) y R13 (rastros) se cierran en la etapa 2 con el empaquetado portable y sus
pruebas de anfitrión; aquí solo se cubre la parte del software.
