# ADR-0008: Política de registros, secretos y temporales
Estado: aceptada
Fecha: 2026-12-21

## Decisión
* Los secretos viajan en `Secret<T>`: se borran al destruirse, su `Debug` muestra `[REDACTED]` y
  no implementan `Display` ni `Serialize`.
* El registro de eventos solo admite `op` (literal fijo), `outcome` y un detalle corto (huella
  corta o contadores). Nunca rutas, nombres de archivo, contenido ni credenciales.
* Toda salida se escribe en un temporal `.crypton-*.tmp` del mismo directorio (0600 en Unix) y se
  publica con renombrado atómico; si la operación falla, el temporal se borra.
* Un corte de golpe (apagón, cierre forzado) no deja borrarlo, y el de un descifrado va sin cifrar. Mientras se usa, el
  temporal está bloqueado: el que no lo está es un resto. Al descifrar se avisa de los que haya en esa carpeta, y se borran si
  la persona lo pide. No se guarda en qué carpetas se trabajó: sería un rastro (2026-12-26).
* Los mensajes de error no distinguen qué factor de autenticación falló ni para quién está
  cifrado un contenedor.

## Verificación
ST-10 en `crates/crypton-core/tests/end_to_end.rs` (busca la credencial y un marcador del claro
en todo el directorio de datos); pruebas de `crypton-storage`.
