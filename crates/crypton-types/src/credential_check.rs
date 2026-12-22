//! Valoración orientativa de una credencial nueva.
//!
//! No mide la seguridad real: rechaza lo que un atacante prueba primero
//! (listas, repeticiones, secuencias) y estima el resto a la baja. Quien copie
//! el almacén puede probar credenciales sin límite; Argon2id lo encarece, pero
//! no salva una credencial previsible.

use crate::MIN_CREDENTIAL_LEN;

/// Raíces muy usadas, en minúsculas y sin tildes ni eñes. Se rechazan solas o
/// con cifras y símbolos alrededor («Contraseña2024!»).
#[rustfmt::skip]
const COMMON: &[&str] = &[
    "password", "passwort", "passw", "pass", "contrasena", "contrasenya", "contra", "clave", "miclave",
    "clavesecreta", "secreto", "secreta", "credencial", "admin", "administrador", "administrator", "root",
    "usuario", "user", "guest", "invitado", "login", "welcome", "bienvenido", "bienvenida", "letmein",
    "changeme", "cambiame", "default", "test", "testing", "prueba", "pruebas", "temporal", "hola",
    "holamundo", "holahola", "hello", "helloworld", "crypton", "cripton", "bitcraft", "seguridad", "security",
    "secret", "master", "superman", "batman", "spiderman", "pokemon", "pikachu", "starwars", "naruto",
    "dragon", "dragonball", "monkey", "shadow", "sunshine", "princess", "princesa", "iloveyou", "teamo",
    "tequiero", "teamomucho", "tequieromucho", "miamor", "amor", "amorcito", "corazon", "football", "futbol",
    "baseball", "basketball", "baloncesto", "realmadrid", "madrid", "barcelona", "barca", "fcbarcelona",
    "atletico", "sevilla", "valencia", "betis", "espana", "mexico", "argentina", "colombia", "computer",
    "ordenador", "internet", "facebook", "google", "instagram", "whatsapp", "microsoft", "windows",
    "minecraft", "fortnite", "michael", "jennifer", "jessica", "ashley", "daniel", "alejandro", "alejandra",
    "carlos", "maria", "mariajose", "jose", "josemaria", "juan", "antonio", "manuel", "francisco", "javier",
    "miguel", "miguelangel", "david", "sergio", "pablo", "alberto", "fernando", "cristina", "patricia",
    "estrella", "mariposa", "chocolate", "caramelo", "familia", "bonita", "hermosa", "whatever", "trustno",
    "freedom", "libertad", "access", "summer", "winter", "spring", "verano", "invierno", "primavera", "otono",
    "enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
    "noviembre", "diciembre", "lunes", "martes", "miercoles", "jueves", "viernes", "sabado", "domingo",
];

/// Secuencias de teclado y de alfabeto, en los dos sentidos.
const ROWS: [&str; 6] = [
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890123456789",
    "qwertyuiopasdfghjklzxcvbnm",
    "qazwsxedcrfvtgbyhnujmikolp",
    "1qaz2wsx3edc4rfv5tgb6yhn",
    "1q2w3e4r5t6y7u8i9o0p",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Fair,
    Good,
}

/// Motivo de rechazo o nivel estimado.
pub fn check(credential: &str) -> Result<Strength, &'static str> {
    if credential.chars().count() < MIN_CREDENTIAL_LEN {
        return Err("es demasiado corta");
    }
    let plain: Vec<char> = credential.chars().map(simplify).collect();
    if repeats(&plain) {
        return Err("repite lo mismo una y otra vez");
    }
    let text: String = plain.iter().collect();
    let backwards: String = plain.iter().rev().collect();
    if ROWS
        .iter()
        .any(|r| r.contains(&text) || r.contains(&backwards))
    {
        return Err("es una secuencia del teclado o del alfabeto");
    }
    if plain.iter().all(char::is_ascii_digit) && plain.len() < 12 {
        return Err("solo tiene cifras: parece una fecha o un teléfono");
    }
    if [None, Some('i'), Some('l')]
        .into_iter()
        .any(|one| common(&plain, one))
    {
        return Err("es de las más usadas y se prueba en segundos");
    }
    Ok(match bits(credential) {
        0..=39 => Strength::Weak,
        40..=59 => Strength::Fair,
        _ => Strength::Good,
    })
}

/// Minúscula sin tilde.
pub(crate) fn simplify(c: char) -> char {
    match c.to_lowercase().next().unwrap_or(c) {
        'á' | 'à' | 'ä' => 'a',
        'é' | 'è' | 'ë' => 'e',
        'í' | 'ì' | 'ï' => 'i',
        'ó' | 'ò' | 'ö' => 'o',
        'ú' | 'ù' | 'ü' => 'u',
        'ñ' => 'n',
        o => o,
    }
}

/// Un trozo de hasta 4 caracteres repetido hasta el final.
fn repeats(s: &[char]) -> bool {
    (1..=4).any(|n| s.len() >= 2 * n && s.iter().zip(&s[n..]).all(|(a, b)| a == b))
}

/// Raíz común con cifras y símbolos alrededor. `one`: además, sustituciones
/// del tipo «p4ssw0rd», leyendo el 1 como esa letra.
fn common(s: &[char], one: Option<char>) -> bool {
    let read = |c: char| match (one, c) {
        (None, c) => c,
        (Some(l), '1' | '!') => l,
        (_, '0') => 'o',
        (_, '3') => 'e',
        (_, '4' | '@') => 'a',
        (_, '5' | '$') => 's',
        (_, '7') => 't',
        (_, c) => c,
    };
    // Los adornos se quitan antes de leer las cifras como letras: cada corte
    // posible deja fuera solo caracteres que no son letras.
    let lead = s.iter().take_while(|c| !c.is_alphabetic()).count();
    let tail = s.iter().rev().take_while(|c| !c.is_alphabetic()).count();
    if lead == s.len() {
        return false;
    }
    (0..=lead).any(|a| {
        (0..=tail).any(|b| {
            let core: String = s[a..s.len() - b].iter().map(|c| read(*c)).collect();
            COMMON.contains(&core.as_str())
        })
    })
}

/// Estimación a la baja, por tramos de letras, cifras y símbolos.
fn bits(s: &str) -> u32 {
    let kind = |c: char| {
        if c.is_alphabetic() {
            0
        } else if c.is_ascii_digit() {
            1
        } else {
            2
        }
    };
    let chars: Vec<char> = s.chars().collect();
    let mut total = 0.0;
    let mut seen: Vec<String> = vec![];
    for run in chars.chunk_by(|a, b| kind(*a) == kind(*b)) {
        let n = run.len() as f64;
        let text: String = run.iter().copied().map(simplify).collect();
        if seen.contains(&text) {
            total += 1.0;
            continue;
        }
        total += match kind(run[0]) {
            0 if looks_random(run) => n * 4.7,
            // Una palabra de diccionario; las más largas, algo más.
            0 => (n * 3.0).min(11.0 + (n - 8.0).max(0.0) * 0.8),
            1 if n == 4.0 && (text.starts_with("19") || text.starts_with("20")) => 6.0,
            1 => n * 3.0,
            _ => (n * 3.0).min(8.0),
        };
        seen.push(text);
    }
    total as u32
}

/// Letras que no forman palabras: una o dos sueltas, muchas consonantes seguidas o mayúsculas
/// intercaladas.
fn looks_random(run: &[char]) -> bool {
    let consonants = run
        .iter()
        .map(|c| simplify(*c))
        .collect::<Vec<_>>()
        .split(|c| "aeiou".contains(*c))
        .map(<[char]>::len)
        .max()
        .unwrap_or(0);
    let inner_upper = run.iter().skip(1).any(|c| c.is_uppercase())
        && run.iter().skip(1).any(|c| c.is_lowercase());
    run.len() <= 2 || consonants >= 5 || (run.len() >= 3 && inner_upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_what_is_tried_first() {
        for s in [
            "corta",
            "password",
            "Password1",
            "P4ssw0rd!",
            "contraseña",
            "Contraseña2024!",
            "12345678",
            "87654321",
            "1234567890",
            "qwertyuiop",
            "abcdefgh",
            "aaaaaaaa",
            "abcabcabc",
            "12121212",
            "19870512",
            "crypton2026",
            "1loveyou",
            "javier1999",
            "1q2w3e4r",
        ] {
            assert!(check(s).is_err(), "{s}");
        }
    }

    #[test]
    fn grades_from_weak_to_good() {
        assert_eq!(check("murcielago1987"), Ok(Strength::Weak));
        assert_eq!(check("mi perro come pan"), Ok(Strength::Fair));
        assert_eq!(
            check("puente lana tigre yogur radio nube costa"),
            Ok(Strength::Good)
        );
        assert_eq!(check("kX9#vTq2!mLp7@zR"), Ok(Strength::Good));
        // Repetir palabras no suma.
        assert!(check("perro gato perro gato perro gato") < Ok(Strength::Good));
    }
}
