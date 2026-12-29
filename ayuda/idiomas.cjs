// Los dos idiomas de la ayuda: sus archivos y los textos fijos de la página.
"use strict";
const VERSION = "1.4.0";
module.exports = {
  es: {
    fichas: "fichas.md", temas: "temas.txt", preguntas: "preguntas.json", salida: "Ayuda de CRYPTON.html",
    plantilla: {
      lang: "es", titulo: "Ayuda de CRYPTON", sub: "Escribe tu duda, pega el texto de un error o elige un tema.",
      duda: "Tu duda", ejemplo: "Por ejemplo: olvidé la contraseña", buscar: "Buscar",
      aviso: "No escribas aquí tu contraseña ni nada secreto. Para ayudarte no hace falta.",
      sinjs: "Tu navegador tiene JavaScript desactivado y esta página lo necesita. También tienes la guía completa en la carpeta <code>docs</code> de CRYPTON.",
      pie: `Esta página funciona sin conexión y no guarda ni envía lo que escribes. CRYPTON no ha pasado una auditoría externa: no lo uses todavía con información real. Ayuda para la versión ${VERSION}.`,
    },
    pagina: {
      ver: "Ver también", otras: "¿No era esto? Quizá buscabas:", encajan: "Temas que encajan", nada: "No lo encuentro",
      prueba: "Prueba con otras palabras, copia el texto del error o busca en los temas de abajo.",
    },
  },
  en: {
    fichas: "fichas.en.md", temas: "temas.en.txt", preguntas: "preguntas.en.json", salida: "CRYPTON help.html",
    plantilla: {
      lang: "en", titulo: "CRYPTON help", sub: "Type your question, paste the text of an error or choose a topic.",
      duda: "Your question", ejemplo: "For example: I forgot my password", buscar: "Search",
      aviso: "Do not type your password or anything secret here. It is not needed to help you.",
      sinjs: "Your browser has JavaScript turned off and this page needs it. The full guide (in Spanish) is in the <code>docs</code> folder of CRYPTON.",
      pie: `This page works offline and does not store or send what you type. CRYPTON has not passed an external audit: do not use it yet with real information. Help for version ${VERSION}.`,
    },
    pagina: {
      ver: "See also", otras: "Not this? You may be looking for:", encajan: "Matching topics", nada: "I cannot find it",
      prueba: "Try other words, copy the text of the error or look in the topics below.",
    },
  },
};
