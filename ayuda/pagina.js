const F = Buscador.leer(FICHAS), $ = id => document.getElementById(id), MINIMA = 2.01, ficha = n => F.find(f => f.titulo === n);
const TEMAS = [
  ["Empezar", ["Qué es CRYPTON y para qué sirve", "¿Es seguro? ¿Puedo usarlo con datos reales?", "Crear tu identidad", "Palabras que usa CRYPTON", "Sistemas compatibles", "Funciona sin internet", "Descargar CRYPTON sin riesgos", "Actualizar CRYPTON", "Desinstalar CRYPTON", "Precio y licencia", "Quién hace CRYPTON"]],
  ["Cifrar y enviar archivos", ["Cifrar un archivo", "Cifrar solo para mí", "Cifrar varios archivos o una carpeta", "Cifrar una nota", "El original después de cifrar", "Enviar el .crp por correo, WhatsApp o la nube", "Firmar lo que envío", "Qué se ve de un archivo cifrado", "Límites de tamaño y cantidad", "Protección post-cuántica", "Quitar el acceso a alguien"]],
  ["Abrir archivos", ["Abrir o descifrar un archivo .crp", "Leer un texto sin guardarlo", "El archivo descifrado", "Un .crp que no es para mí", "Comprobar un archivo sin abrirlo", "Saber quién envió un archivo", "Se cortó la luz mientras descifraba"]],
  ["Contactos", ["Añadir un contacto", "La huella: las 16 palabras", "La otra persona necesita CRYPTON", "Eliminar un contacto", "Renovar o revocar una identidad", "Certificado de revocación anticipado"]],
  ["Mensajes", ["Enviar un mensaje", "Leer, borrar o conservar un mensaje", "Adjuntar un archivo a un mensaje", "Grupos", "No me deja enviar más mensajes", "Un mensaje no se abre", "He perdido el archivo de un mensaje enviado", "Mensajes muy delicados: dos equipos", "La captura de pantalla sale negra"]],
  ["Contraseña, copias y cuentas", ["He olvidado la contraseña (credencial)", "Contraseña incorrecta o acceso bloqueado", "Alguien ha visto mi contraseña", "Elegir una buena contraseña", "Archivo de clave (segunda protección)", "Hacer una copia de seguridad", "Restaurar una copia de seguridad", "Cuentas: administrador, usuario y operador", "Que otra persona pueda entrar si me pasa algo"]],
  ["USB, equipos y ajustes", ["Usar CRYPTON desde un USB", "Usar CRYPTON en varios equipos", "Me han robado o he perdido el USB o el equipo", "Mi ordenador puede estar infectado", "Limpiar los rastros en un equipo", "Bloqueo automático de la sesión", "Guardian", "Idioma, tamaño de letra y modo oscuro", "Atajos de teclado"]],
  ["Errores y avisos", ["El antivirus bloquea CRYPTON", "Windows avisa de «editor desconocido»", "El software está alterado o hay que repararlo", "Linux: permiso denegado o no se abre", "El archivo está alterado, cortado o dañado", "Versión no soportada", "El archivo ya existe", "Tu cuenta no puede hacer eso", "Otro programa ha cambiado el almacén", "Poco espacio en el disco", "Lista de revocación obsoleta", "Avisar de un fallo o pedir ayuda"]],
];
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
