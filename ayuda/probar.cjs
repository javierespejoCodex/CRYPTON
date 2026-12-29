// Comprueba las fichas, los nombres que citan de la aplicación y el buscador: node ayuda/probar.cjs
"use strict";
const fs = require("fs"), path = require("path"), B = require("./buscar.js");
const leer = f => fs.readFileSync(path.join(__dirname, f), "utf8").replace(/\r/g, "");
const md = leer("fichas.md"), pagina = leer("pagina.js"), fichas = B.leer(md), titulos = fichas.map(f => f.titulo), fallos = [];

// Fichas: sin repetir, bien escritas, enlazadas a fichas que existen y todas en la lista de temas.
if (new Set(titulos).size !== titulos.length) fallos.push("hay fichas repetidas");
const temas = leer("temas.txt").trim().split("\n").flatMap(l => l.slice(l.indexOf(": ") + 2).split(" | "));
for (const t of titulos) if (temas.filter(x => x === t).length !== 1) fallos.push(`«${t}» debe estar una vez en temas.txt`);
for (const t of temas) if (!titulos.includes(t)) fallos.push(`tema sin ficha: «${t}»`);
for (const f of fichas) {
  if (!f.texto || /^(claves|frases|ver):/m.test(f.texto)) fallos.push(`«${f.titulo}»: ficha mal escrita`);
  for (const v of f.ver) if (!titulos.includes(v)) fallos.push(`«${f.titulo}» enlaza a «${v}», que no existe`);
}

// Botones y secciones, en cursiva en las fichas: tienen que existir en la aplicación con ese nombre.
const DE_GITHUB = ["Releases", "Security › Report a vulnerability"];
const rs = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? rs(path.join(d, e.name)) : e.name.endsWith(".rs") ? [path.join(d, e.name)] : []);
const app = rs(path.join(__dirname, "../apps/crypton-desktop/src")).map(f => fs.readFileSync(f, "utf8")).join("\n");
const nombres = new Set([...md.matchAll(/(?<!\*)\*([^*\n]+)\*(?!\*)/g)].map(m => m[1]));
for (const n of nombres) if (!DE_GITHUB.includes(n) && !app.includes('"' + n)) fallos.push(`la aplicación no tiene «${n}»`);

// Buscador: la ficha esperada sale entre las tres primeras. `null`: no hay ficha que mostrar.
const MINIMA = +pagina.match(/MINIMA = ([\d.]+)/)[1], preguntas = JSON.parse(leer("preguntas.json"));
if (!app.includes(`MIN_SCORE: f64 = ${MINIMA};`)) fallos.push("la nota mínima no es la misma en help.rs");
let primera = 0, total = 0;
for (const { pregunta, ficha } of preguntas) {
  const r = B.buscar(fichas, pregunta).filter(x => x.nota >= MINIMA).slice(0, 3).map(x => x.f.titulo);
  if (ficha === null) { if (r.length) fallos.push(`«${pregunta}» no debería encontrar «${r[0]}»`); continue; }
  const valen = [].concat(ficha); total++;
  for (const v of valen) if (!titulos.includes(v)) fallos.push(`preguntas.json: no existe la ficha «${v}»`);
  if (valen.includes(r[0])) primera++;
  if (!r.some(t => valen.includes(t))) fallos.push(`«${pregunta}» no encuentra «${valen.join("» ni «")}»`);
}
console.log(`${titulos.length} fichas, ${nombres.size} nombres de la aplicación y ${preguntas.length} preguntas (${primera} de ${total} a la primera)`);
for (const f of fallos) console.error("- " + f);
process.exit(fallos.length ? 1 : 0);
