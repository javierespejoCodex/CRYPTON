# ADR-0018: Huella en palabras, comprobación recordada y cambio de identidad en un archivo
Estado: aceptada
Fecha: 2026-12-22

## Contexto
La seguridad de cifrar a un contacto depende de que su documento sea el auténtico, y eso solo se sabe
comparando la huella con su titular. Hasta ahora la aplicación lo pedía, pero la huella son 64
caracteres (se acaba comparando solo el principio) y no quedaba constancia de haberlo hecho. Además,
renovar una identidad generaba dos archivos que había que importar por separado.

## Decisión

### Huella en palabras
* Se muestran **16 palabras: los 16 primeros bytes de la huella**, una por byte, de una lista fija de
  256 palabras españolas sin tildes ni eñes, distintas en sus tres primeras letras
  (`crates/crypton-types/src/words.rs`).
* 128 bits bastan: para suplantar a alguien hay que encontrar otra identidad con *esas* palabras
  (segunda preimagen, del orden de 2^128). Las 32 palabras de la huella completa no se leerían enteras.
* **La lista es parte del formato.** Una prueba fija su contenido: cambiarla haría que dos versiones
  mostraran palabras distintas. Se usan las mismas con la interfaz en inglés.
* El QR contiene la huella completa en hexadecimal. Sirve para pasarla a un móvil y enviarla como texto;
  CRYPTON no lee códigos con la cámara.
* Comparar exige **coincidencia completa** (16 palabras o 64 cifras). Un trozo no vale.

### Huella comprobada
* `contacts.json` guarda, por contacto, cuándo se comprobó (`verified_unix`). La marca la pone un
  administrador y queda en el registro de eventos (`contact.verify`).
* Cifrar a un contacto sin comprobar **avisa, pero no se bloquea**: la decisión sigue siendo del usuario.
* La sucesora de una identidad comprobada también cuenta como comprobada, porque la anterior la firmó,
  **solo si conserva el nombre**. Quitar la marca la quita a toda la cadena.

### Cambio de identidad
* `crypton-identity-change/v1` es un JSON con el documento nuevo y el registro de revocación que lo
  nombra sucesor. No añade confianza ni firma propia: se comprueban las dos partes y que se
  correspondan.
* Se importa como un contacto. Exige que la identidad anterior ya sea un contacto y no esté revocada
  por otro motivo, y aplica los dos cambios en una sola escritura.
* La CLI sigue generando además los dos archivos de siempre, para contactos con la versión 1.0.0.

## Consecuencias
* **Positivas:** comparar es práctico y se nota cuando no se ha hecho; renovar es un paso para cada parte.
* **Límite:** `contacts.json` no está autenticado. Quien pueda modificar la carpeta de datos puede
  poner la marca, igual que ya podía cambiar el documento del contacto.
* **Límite:** la marca solo dice que alguien afirmó haber comparado. CRYPTON no sabe quién leyó las palabras.
* Una versión anterior ignora la marca y, al guardar contactos, la pierde: habría que volver a comprobar.
* Dependencia nueva solo en el escritorio: `qrcodegen` (MIT, sin dependencias, prohíbe `unsafe`).

## Verificación
* `verified_fingerprint_is_remembered_and_inherited` e
  `identity_change_must_be_signed_by_a_known_identity` (`crypton-core`): coincidencia parcial, partes
  mezcladas de dos personas, identidad desconocida y ya comprometida.
* Los QR de las capturas de la interfaz se leyeron con OpenCV, en claro y en oscuro.
