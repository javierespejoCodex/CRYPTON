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
| Uso de identidad revocada | Revocación firmada, estado absorbente, rechazo al cifrar y al descifrar | ST-13 |
| Revocación falsificada | Debe estar firmada por la propia identidad | IT |

## Qué NO protege (límites explícitos)

* **Equipo anfitrión comprometido.** Malware con acceso a la memoria, al teclado o a los archivos
  puede capturar la credencial y el contenido en claro.
* **Ataque fuera de línea a la credencial.** Quien copie `keystore.json` puede probar
  credenciales sin el contador de intentos; solo le frena el coste de Argon2id. Usa credenciales
  largas. Un token independiente (alternativa B del USB, D-03) queda para la etapa 2.
* **Autenticidad del remitente.** CRP 0.1 no firma los contenedores (CU-02 pendiente): un
  destinatario sabe que el contenido no fue alterado *tras* cifrarse, pero no quién lo cifró.
  Cualquiera con tu documento público puede cifrarte archivos.
* **Verificación de huellas.** Importar un documento autofirmado no prueba a quién pertenece:
  compara la huella con su titular por un canal independiente.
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
