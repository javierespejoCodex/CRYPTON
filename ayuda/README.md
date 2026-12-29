# Ayuda de CRYPTON

`Ayuda de CRYPTON.html` y `CRYPTON help.html` (en inglés) responden a las dudas más comunes. Cada una es un solo archivo: se descarga, se abre con doble clic y funciona sin conexión. No usa IA,
no guarda lo que se escribe y el navegador le impide conectarse a nada.

> **Va al lado de la carpeta CRYPTON, nunca dentro de `bin/`:** un archivo ajeno junto a los programas bloquea el medio. La página no va firmada:
> si te llega por otro sitio, compárala con la de este repositorio.

| Archivo | Qué es |
|---|---|
| `fichas.md`, `fichas.en.md` | Los textos, en el mismo orden en los dos idiomas. `claves` y `frases` solo sirven para buscar; `ver` enlaza a otras fichas |
| `buscar.js` | El buscador, con las palabras de cada idioma |
| `idiomas.cjs` | Los archivos y los textos fijos de cada idioma |
| `temas.txt`, `temas.en.txt` | Los temas y las fichas de cada uno |
| `pagina.js`, `plantilla.html` | La página |
| `preguntas.json`, `preguntas.en.json` | Preguntas de ejemplo y la ficha que debe salir |

Al cambiar algo:

```powershell
node ayuda/construir.cjs   # vuelve a crear las páginas
node ayuda/probar.cjs      # fichas, enlaces, nombres de la aplicación y buscador
```

La aplicación lleva las mismas fichas dentro (**F1**), con el buscador copiado en `apps/crypton-desktop/src/help.rs`; su prueba usa las mismas
preguntas. Un cambio en `buscar.js` hay que hacerlo también allí.

El CI repite las dos comprobaciones. Si se cambia el nombre de un botón que cita una ficha, la prueba falla. Las preguntas las ha escrito el propio
proyecto: demuestran que el buscador no empeora, no que entienda cualquier duda.
