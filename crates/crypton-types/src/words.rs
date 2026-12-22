//! Palabras para leer una huella en voz alta (ADR-0018) y para sugerir frases.
//!
//! 256 palabras españolas sin tildes ni eñes: cada una vale un byte. Se
//! distinguen por sus tres primeras letras. **La lista es parte del formato**:
//! cambiar u ordenar de otro modo una palabra haría que dos versiones de
//! CRYPTON mostraran palabras distintas para la misma huella.

#[rustfmt::skip]
pub const WORDS: [&str; 256] = [
    "abeja", "actor", "agua", "aire", "alba", "aldea", "aliado", "altar",
    "amigo", "ancla", "antena", "apio", "arado", "arbol", "arena", "aroma",
    "arpa", "arroz", "astro", "atlas", "atun", "aviso", "azada", "azucar",
    "bahia", "baile", "bambu", "banco", "batuta", "baul", "beso", "bicho",
    "blusa", "bolsa", "bosque", "boxeo", "brazo", "brillo", "bruma", "bucle",
    "buho", "cacao", "cadena", "caja", "calma", "camino", "cedro", "cena",
    "chico", "cielo", "cine", "circo", "clavel", "clima", "cobre", "coche",
    "codo", "cohete", "cola", "conejo", "coral", "costa", "crema", "cuadro",
    "cubo", "cueva", "dado", "danza", "disco", "divan", "dragon", "ducha",
    "dulce", "embudo", "empate", "enano", "encina", "enero", "ensayo", "epoca",
    "equipo", "erizo", "exito", "falda", "faro", "fecha", "feliz", "flauta",
    "flor", "fosil", "frase", "fresa", "fruta", "fuego", "funda", "gacela",
    "gafas", "gamba", "ganso", "gato", "genio", "globo", "gota", "grano",
    "grua", "gusano", "hacha", "halcon", "harina", "helado", "hilo", "hogar",
    "hoja", "hongo", "horno", "hotel", "humo", "icono", "idea", "isla",
    "jabon", "jardin", "joya", "jugo", "jungla", "koala", "labio", "lago",
    "lana", "lapiz", "leche", "leon", "letra", "libro", "lirio", "llave",
    "lluvia", "loro", "lunes", "lupa", "madera", "mango", "mapa", "marfil",
    "mayo", "melon", "mesa", "metal", "miel", "molino", "morsa", "motor",
    "mundo", "museo", "nabo", "nave", "nido", "nogal", "norte", "nube",
    "nuez", "oasis", "olivo", "olla", "onda", "opera", "oreja", "orilla",
    "oruga", "oxido", "pajaro", "panda", "papel", "parque", "pasta", "patio",
    "pavo", "pecera", "pelota", "pesca", "petalo", "piano", "pirata", "pluma",
    "poema", "polvo", "pomelo", "portal", "pozo", "primo", "puente", "pulpo",
    "punto", "queso", "radio", "raiz", "rama", "ratita", "receta", "reloj",
    "remo", "ribera", "risa", "ritmo", "robot", "roca", "rubi", "rueda",
    "ruido", "rumba", "saco", "sandia", "sauce", "seda", "selva", "siglo",
    "silla", "sirena", "sofa", "sombra", "suelo", "sultan", "tabla", "tacon",
    "taller", "tarde", "taza", "techo", "tejado", "telar", "templo", "tigre",
    "tinta", "toalla", "tomate", "torre", "trigo", "trueno", "tunel", "turron",
    "vaca", "valle", "vapor", "vela", "venado", "verano", "viaje", "vidrio",
    "visera", "volcan", "yate", "yegua", "yogur", "yunque", "zanja", "zorro",
];
