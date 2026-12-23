# Etapa 4 — CRYPTON Guardian: cierre

Fecha: 2026-12-23. Plan maestro, cap. 14: «Monitor, diagnóstico, asistente de IA aislado, políticas y restauración firmada». Prueba de salida:
«módulo auxiliar probado sin acceso a secretos».

**Conclusión: el trabajo de la etapa está terminado y su prueba de salida se cumple. El cierre es provisional**: faltan la ejecución en Linux de las
pruebas del recinto y la [revisión externa](../revision/guia-revisor.md).

## Qué se entrega

| Pide la memoria | Hecho | Evidencia |
|---|---|---|
| Sin acceso a secretos | `crypton-guardian` no puede enlazar con los módulos que tienen claves; solo recibe códigos y cantidades | ST-16, ST-34 |
| Monitor | Comprobaciones cada minuto con la sesión abierta; bloqueo si cambia el software del medio | `monitor.rs`, `app/watch.rs` |
| Diagnóstico | Causa, evidencia y acción recomendada; el origen, primero | 48 de 49 casos nuevos ([informe](../measurements/2026-12-23-asistente.md)) |
| Políticas | Un motor determinista valida cada propuesta y prepara un plan que caduca y vale una vez | ST-15, ST-35 |
| Restauración firmada | Reparación desde la copia firmada del medio o desde otro paquete de la misma versión | ST-11, ST-12, `policy/tests.rs` |
| Asistente de IA aislado | **Medido y descartado:** acierta menos que las reglas. El recinto queda hecho para el mensajero (ADR-0025) | ST-36, ST-37 en Windows |

La memoria describe una IA que propone. CRYPTON no la incluye: el motor trata igual cualquier propuesta, venga de las reglas o de un programa.

## Riesgos que esta etapa debía cerrar

La memoria (§ 14.4) pide decir qué se cierra, con qué evidencia y qué se acepta.

| Riesgo | Resultado | Evidencia | Se acepta |
|---|---|---|---|
| **R11.** La IA ejecuta una acción peligrosa | **Cerrado para esta versión:** no hay IA, y ninguna propuesta se ejecuta sin validarla y confirmarla | ST-15, ST-16, ST-35 | Un programa ya alterado puede saltarse sus propias reglas. Si algún día se añade una IA, se vuelve a abrir |
| **R07.** Actualización maliciosa (crítico) | **Tratado; pendiente de la revisión externa.** Solo paquetes firmados, no anteriores ni bloqueados; se comprueban antes de sustituir nada | ST-04, ST-05, ST-11, ST-12 | Quien robe la clave de publicación puede firmar lo que quiera. Quien escriba en el medio puede bajar la versión mínima. Los instaladores de Windows van sin firma de código |

R07 es uno de los cuatro riesgos críticos, y la memoria no permite aceptarlos solo por escrito (§ 8.5). Por eso no se da por cerrado hasta que
alguien ajeno lo revise. El estado de los catorce está en el [modelo de amenazas](../threat-model/README.md#riesgos-de-la-memoria).

## Qué queda

| Pendiente | Depende de |
|---|---|
| Ejecutar ST-36 y ST-37 en Linux x86-64 y ARM64 | Subir los cambios: lo hace el CI |
| Validar `win-custody` (ADR-0025) | El autor. No afecta a lo que se distribuye |
| Revisión externa | Encontrar a quien la haga. La guía está lista |

## Puerta G4: hacia el hardware

| Condición | Estado |
|---|---|
| Núcleo estable | **No:** CRP 1.0 y las identidades son candidatos hasta la revisión externa |
| Mediciones reales de memoria, CPU y almacenamiento | **Parcial:** hechas en un PC de 2014 y en servidores; falta un equipo modesto (D-09) |
| API documentada | **Parcial:** `crypton-api` está comentada en el código, sin documento propio ni compromiso de estabilidad |
| Pruebas reproducibles | **Sí:** dependencias fijadas, vectores fijos y CI en tres plataformas |

**La puerta G4 no se puede cruzar todavía.** Además, la memoria no admite hardware hasta cerrar la etapa 1, que espera a D-04.
