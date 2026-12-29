// Comprueba, en cada idioma, las fichas, los nombres que citan de la aplicación y el buscador: node ayuda/probar.cjs
"use strict";
const fs = require("fs"), path = require("path"), crearBuscador = require("./buscar.js"), IDIOMAS = require("./idiomas.cjs");
const leer = f => fs.readFileSync(path.join(__dirname, f), "utf8").replace(/\r/g, "");
const MINIMA = +leer("pagina.js").match(/MINIMA = ([\d.]+)/)[1], fallos = [], formas = {};
const rs = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? rs(path.join(d, e.name)) : e.name.endsWith(".rs") ? [path.join(d, e.name)] : []);
const app = rs(path.join(__dirname, "../apps/crypton-desktop/src")).map(f => fs.readFileSync(f, "utf8")).join("\n");
if (!app.includes(`MIN_SCORE: f64 = ${MINIMA};`)) fallos.push("la nota mínima no es la misma en help.rs");

for (const [idioma, i] of Object.entries(IDIOMAS)) {
  const falla = t => fallos.push(`${idioma}: ${t}`), B = crearBuscador(idioma);
  const md = leer(i.fichas), fichas = B.leer(md), titulos = fichas.map(f => f.titulo);

  // Fichas: sin repetir, bien escritas, enlazadas a fichas que existen y todas en la lista de temas.
  if (new Set(titulos).size !== titulos.length) falla("hay fichas repetidas");
  const lineas = leer(i.temas).trim().split("\n").map(l => l.slice(l.indexOf(": ") + 2).split(" | ")), temas = lineas.flat();
  for (const t of titulos) if (temas.filter(x => x === t).length !== 1) falla(`«${t}» debe estar una vez en ${i.temas}`);
  for (const t of temas) if (!titulos.includes(t)) falla(`tema sin ficha: «${t}»`);
  for (const f of fichas) {
    if (!f.texto || /^(claves|frases|ver):/m.test(f.texto)) falla(`«${f.titulo}»: ficha mal escrita`);
    for (const v of f.ver) if (!titulos.includes(v)) falla(`«${f.titulo}» enlaza a «${v}», que no existe`);
  }
  // Las fichas van en el mismo orden en los dos idiomas: se comparan los enlaces, los temas, los pasos, las órdenes y los botones.
  const num = t => titulos.indexOf(t);
  const nombresDe = t => [...t.matchAll(/(?<!\*)\*([^*\n]+)\*(?!\*)/g)].map(m => m[1]);
  formas[idioma] = {
    fichas: fichas.map(f => [f.ver.map(num), f.texto.split("\n").map(l => (l.match(/^(\d+\.|-) /) || [""])[0]), nombresDe(f.texto).length, f.texto.split("`").length]),
    temas: lineas.map(l => l.map(num)),
  };

  // Botones y secciones, en cursiva en las fichas: tienen que existir en la aplicación con ese nombre.
  const DE_GITHUB = ["Releases", "Security › Report a vulnerability"], nombres = new Set(nombresDe(md));
  for (const n of nombres) if (!DE_GITHUB.includes(n) && !app.includes('"' + n)) falla(`la aplicación no tiene «${n}»`);

  // Buscador: la ficha esperada sale entre las tres primeras. `null`: no hay ficha que mostrar.
  const preguntas = JSON.parse(leer(i.preguntas));
  let primera = 0, total = 0;
  for (const { pregunta, ficha } of preguntas) {
    const r = B.buscar(fichas, pregunta).filter(x => x.nota >= MINIMA).slice(0, 3).map(x => x.f.titulo);
    if (ficha === null) { if (r.length) falla(`«${pregunta}» no debería encontrar «${r[0]}»`); continue; }
    const valen = [].concat(ficha); total++;
    for (const v of valen) if (!titulos.includes(v)) falla(`${i.preguntas}: no existe la ficha «${v}»`);
    if (valen.includes(r[0])) primera++;
    if (!r.some(t => valen.includes(t))) falla(`«${pregunta}» no encuentra «${valen.join("» ni «")}»: ${r.join(" | ")}`);
  }
  // Palabras que JavaScript usa por dentro.
  for (const p of ["constructor", "toString"]) B.buscar(fichas, p);
  console.log(`${idioma}: ${titulos.length} fichas, ${nombres.size} nombres de la aplicación y ${preguntas.length} preguntas (${primera} de ${total} a la primera)`);
}
if (formas.es.fichas.length !== formas.en.fichas.length) fallos.push("no hay las mismas fichas en los dos idiomas");
else formas.es.fichas.forEach((f, n) => { if (JSON.stringify(f) !== JSON.stringify(formas.en.fichas[n])) fallos.push(`la ficha ${n + 1} no es igual en los dos idiomas:\n  ${JSON.stringify(f)}\n  ${JSON.stringify(formas.en.fichas[n])}`); });
if (JSON.stringify(formas.es.temas) !== JSON.stringify(formas.en.temas)) fallos.push("los temas no son los mismos en los dos idiomas");
for (const f of fallos) console.error("- " + f);
process.exit(fallos.length ? 1 : 0);
