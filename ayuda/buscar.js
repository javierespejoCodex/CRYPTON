// Buscador de fichas: sin IA, sin red y siempre con el mismo resultado.
(function (raiz) {
  const VACIAS = new Set(("a al algo ante aqui asi aun cada como con cual cuando de del desde donde e el ella ellos en entre era es esa ese eso esta este esto estoy ha han hasta hay he la las le les lo los mas me mi mis muy ni no nos o os para pero por porque que quien quiero se ser si sin sobre son su sus tan te tengo ti tiene tu tus un una uno unos y ya yo puedo puede hago hacer crypton cripton ver dime cosa q").split(" "));
  // Formas distintas de decir lo mismo.
  const IGUALES = { credencial: "contraseña", password: "contraseña", contrasenya: "contraseña", contrasena: "contraseña", clave: "contraseña", pendrive: "usb", pincho: "usb", memoria: "usb", encriptar: "cifrar", encripto: "cifrar", encriptado: "cifrar", desencriptar: "descifrar", desencripto: "descifrar", backup: "copia", respaldo: "copia", respaldar: "copia", movil: "iphone", ordenador: "equipo", pc: "equipo", portatil: "equipo", amigo: "contacto", pantallazo: "captura", kaspersky: "antivirus", avast: "antivirus" };
  const limpia = t => t.toLowerCase().replace(/ñ/g, "\u0001").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/\u0001/g, "ñ");
  const raizDe = p => { p = p.replace(/(ando|iendo|ados?|adas?|idos?|idas?|ar|er|ir|es|as|os|an|en|s|a|e|o)$/, m => p.length - m.length >= 3 ? "" : m); return p.slice(0, 6); };
  const sueltas = t => limpia(t).match(/[a-zñ0-9]+/g) || [];
  const palabras = t => sueltas(t).filter(p => !VACIAS.has(p) && p.length > 1).map(p => raizDe(limpia(IGUALES[p] || p)));
  // Trozos de tres letras: sirven para comparar frases enteras aunque tengan faltas.
  const trozos = t => { const s = " " + sueltas(t).join(" ") + " ", r = new Set(); for (let i = 0; i < s.length - 2; i++) r.add(s.slice(i, i + 3)); return r; };
  const parecido = (a, b) => { let n = 0; for (const x of a) if (b.has(x)) n++; return 2 * n / (a.size + b.size || 1); };
  // ¿Se diferencian en una sola letra (cambiada, de más, de menos o cruzada)?
  function casi(a, b) {
    if (Math.abs(a.length - b.length) > 1) return false;
    let i = 0; while (i < a.length && a[i] === b[i]) i++;
    const x = a.slice(i), y = b.slice(i);
    return x.slice(1) === y.slice(1) || x === y.slice(1) || x.slice(1) === y || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
  }
  function leer(md) {
    return md.split(/^# /m).slice(1).map(b => {
      const l = b.replace(/\r/g, "").split("\n"), t = l.shift().trim(), campo = {};
      for (let m; (m = l[0].match(/^(claves|frases): (.*)/));) { campo[m[1]] = m[2]; l.shift(); }
      const i = l.findIndex(x => x.startsWith("ver: ")), ver = i < 0 ? [] : l.splice(i, 1)[0].slice(5).split(" | ");
      const texto = l.join("\n").trim(), frases = (campo.frases || "").split(" | ").filter(Boolean), peso = new Map();
      for (const [parte, n] of [[t, 3], [campo.claves || "", 3], [frases.join(" "), 2], [texto, .5]]) for (const p of new Set(palabras(parte))) peso.set(p, (peso.get(p) || 0) + n);
      return { titulo: t, texto, ver, peso, frases: [t, ...frases].map(trozos) };
    });
  }
  function buscar(fichas, pregunta) {
    const N = fichas.length, veces = new Map(), q = new Map();
    for (const f of fichas) for (const p of f.peso.keys()) veces.set(p, (veces.get(p) || 0) + 1);
    for (const p of palabras(pregunta)) {
      if (veces.has(p)) q.set(p, 1);
      else if (p.length > 3) for (const v of veces.keys()) if (v.length > 3 && casi(p, v)) q.set(v, .7);
    }
    const entera = trozos(pregunta);
    return fichas.map(f => {
      let nota = 0;
      for (const [p, n] of q) { const w = f.peso.get(p) || 0; nota += n * Math.log(1 + N / (1 + veces.get(p))) * w / (w + 1.5); }
      const igual = Math.max(...f.frases.map(x => parecido(entera, x)));
      return { f, nota: nota + 6 * Math.max(0, igual - .3) };
    }).filter(r => r.nota > 0).sort((a, b) => b.nota - a.nota);
  }
  const api = { leer, buscar, palabras };
  if (typeof module !== "undefined") module.exports = api; else raiz.Buscador = api;
})(globalThis);
