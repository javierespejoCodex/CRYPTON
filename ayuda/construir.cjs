// Junta la ayuda en un solo archivo HTML que funciona sin conexión.
//   node ayuda/construir.cjs               crea «Ayuda de CRYPTON.html»
//   node ayuda/construir.cjs --comprobar   falla si el archivo guardado no corresponde a las fichas
"use strict";
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const leer = f => fs.readFileSync(path.join(__dirname, f), "utf8").replace(/\r/g, "");
const SALIDA = "Ayuda de CRYPTON.html";

const js = '"use strict";\nconst FICHAS = ' + JSON.stringify(leer("fichas.md")).replace(/</g, "\\u003c") + ";\nconst LISTA = " + JSON.stringify(leer("temas.txt")).replace(/</g, "\\u003c") + ";\n" + leer("buscar.js") + leer("pagina.js");
const plantilla = leer("plantilla.html"), css = plantilla.match(/<style>([\s\S]*?)<\/style>/)[1];
const huella = t => "'sha256-" + crypto.createHash("sha256").update(t).digest("base64") + "'";
// El navegador solo admite este código exacto y no deja que la página se conecte a nada.
const politica = `default-src 'none'; script-src ${huella(js)}; style-src ${huella(css)}; base-uri 'none'; form-action 'none'`;
const html = plantilla.replace("__CSP__", () => politica).replace("__CODIGO__", () => js);

if (!process.argv.includes("--comprobar")) {
  fs.writeFileSync(path.join(__dirname, SALIDA), html);
  console.log(`${SALIDA}: ${Math.round(Buffer.byteLength(html) / 1024)} KB`);
} else if (leer(SALIDA) !== html) {
  console.error(`${SALIDA} no corresponde a las fichas: ejecuta node ayuda/construir.cjs`);
  process.exit(1);
} else console.log(`${SALIDA}: al día`);
