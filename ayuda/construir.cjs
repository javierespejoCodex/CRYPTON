// Junta la ayuda de cada idioma en un solo archivo HTML que funciona sin conexión.
//   node ayuda/construir.cjs               crea las páginas
//   node ayuda/construir.cjs --comprobar   falla si las guardadas no corresponden a las fichas
"use strict";
const fs = require("fs"), path = require("path"), crypto = require("crypto"), IDIOMAS = require("./idiomas.cjs");
const leer = f => fs.readFileSync(path.join(__dirname, f), "utf8").replace(/\r/g, "");
const texto = t => JSON.stringify(t).replace(/</g, "\\u003c");
const huella = t => "'sha256-" + crypto.createHash("sha256").update(t).digest("base64") + "'";

for (const [idioma, i] of Object.entries(IDIOMAS)) {
  const datos = { IDIOMA: idioma, T: i.pagina, FICHAS: leer(i.fichas), LISTA: leer(i.temas) };
  const js = '"use strict";\n' + Object.entries(datos).map(([n, v]) => `const ${n} = ${texto(v)};\n`).join("") + leer("buscar.js") + leer("pagina.js");
  const plantilla = leer("plantilla.html").replace(/\{\{(\w+)\}\}/g, (_, n) => {
    if (!Object.hasOwn(i.plantilla, n)) throw new Error(`falta «${n}» en ${idioma}`);
    return i.plantilla[n];
  });
  const css = plantilla.match(/<style>([\s\S]*?)<\/style>/)[1];
  // El navegador solo admite este código exacto y no deja que la página se conecte a nada.
  const politica = `default-src 'none'; script-src ${huella(js)}; style-src ${huella(css)}; base-uri 'none'; form-action 'none'`;
  const html = plantilla.replace("__CSP__", () => politica).replace("__CODIGO__", () => js);
  if (!process.argv.includes("--comprobar")) {
    fs.writeFileSync(path.join(__dirname, i.salida), html);
    console.log(`${i.salida}: ${Math.round(Buffer.byteLength(html) / 1024)} KB`);
  } else if (leer(i.salida) !== html) {
    console.error(`${i.salida} no corresponde a las fichas: ejecuta node ayuda/construir.cjs`);
    process.exitCode = 1;
  } else console.log(`${i.salida}: al día`);
}
