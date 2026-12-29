const F = Buscador.leer(FICHAS), $ = id => document.getElementById(id), MINIMA = 2.01, ficha = n => F.find(f => f.titulo === n);
// De temas.txt: «Tema: ficha | ficha».
const TEMAS = LISTA.trim().split("\n").map(l => [l.slice(0, l.indexOf(": ")), l.slice(l.indexOf(": ") + 2).split(" | ")]);
const nodo = (tipo, texto) => { const n = document.createElement(tipo); if (texto) n.textContent = texto; return n; };
// Negrita, cursiva y código. Solo crea texto: nunca interpreta HTML.
function linea(n, t) {
  for (const m of t.matchAll(/\*\*(.+?)\*\*|\*(.+?)\*|`(.+?)`|([^*`]+|[*`])/g))
    n.append(m[1] ? nodo("strong", m[1]) : m[2] ? nodo("em", m[2]) : m[3] ? nodo("code", m[3]) : m[4]);
  return n;
}
function pintar(texto) {
  const caja = document.createDocumentFragment(); let lista = null;
  for (const l of texto.split("\n")) {
    const m = l.match(/^(\d+\.|-) (.*)/);
    if (!m) { lista = null; if (l) caja.append(linea(nodo("p"), l)); continue; }
    const tipo = m[1] === "-" ? "UL" : "OL";
    if (!lista || lista.tagName !== tipo) caja.append(lista = nodo(tipo));
    lista.append(linea(nodo("li"), m[2]));
  }
  return caja;
}
const boton = f => { const b = nodo("button", f.titulo); b.type = "button"; b.onclick = () => { mostrar(f, []); scrollTo(0, 0); }; return b; };
const fila = fs => { const d = nodo("div"); d.className = "fila"; d.append(...fs.map(boton)); return d; };
const hallar = t => Buscador.buscar(F, t).filter(x => x.nota >= MINIMA).map(x => x.f);
function mostrar(f, otras) {
  const a = nodo("article"); a.append(nodo("h2", f.titulo), pintar(f.texto));
  if (f.ver.length) a.append(nodo("h3", "Ver también"), fila(f.ver.map(ficha)));
  $("r").replaceChildren(a);
  otras = otras.filter(o => !f.ver.includes(o.titulo));
  if (otras.length) $("r").append(nodo("h3", "¿No era esto? Quizá buscabas:"), fila(otras));
}
// Mientras se escribe, solo se proponen temas; la respuesta sale al pulsar Buscar o uno de ellos.
$("q").oninput = () => {
  const r = $("q").value.trim().length < 3 ? [] : hallar($("q").value).slice(0, 5);
  $("r").replaceChildren(...(r.length ? [nodo("h3", "Temas que encajan"), fila(r)] : []));
};
$("f").onsubmit = e => {
  e.preventDefault(); if (!$("q").value.trim()) return;
  const r = hallar($("q").value).slice(0, 4);
  if (r.length) return mostrar(r[0], r.slice(1));
  const a = nodo("article"); a.append(nodo("h2", "No lo encuentro"), nodo("p", "Prueba con otras palabras, copia el texto del error o busca en los temas de abajo.")); $("r").replaceChildren(a);
};
for (const [t, fs] of TEMAS) {
  const d = nodo("details"); d.open = t === "Empezar";
  d.append(nodo("summary", t), fila(fs.map(ficha))); $("temas").append(d);
}
