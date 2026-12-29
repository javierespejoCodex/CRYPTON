//! Fichas de ayuda y su buscador, los mismos que en la página de `ayuda/`.
//! Van dentro del programa, así que las cubre su firma. Sin red y sin IA.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::i18n::{self, Lang};

/// Por debajo de esta nota, la ficha no tiene que ver con lo que se pregunta.
/// Es la de `ayuda/pagina.js`.
const MIN_SCORE: f64 = 2.03;

#[derive(Debug)]
pub struct Card {
    pub title: String,
    pub text: String,
    pub see: Vec<String>,
    weight: HashMap<String, f64>,
    phrases: Vec<HashSet<[char; 3]>>,
}

#[derive(Debug)]
pub struct Help {
    lang: Lang,
    pub cards: Vec<Card>,
    /// Tema y sus fichas.
    pub topics: Vec<(String, Vec<String>)>,
}

/// La ayuda en el idioma de la interfaz.
pub fn help() -> &'static Help {
    help_in(i18n::lang())
}

fn help_in(lang: Lang) -> &'static Help {
    static ES: OnceLock<Help> = OnceLock::new();
    static EN: OnceLock<Help> = OnceLock::new();
    match lang {
        Lang::Es => ES.get_or_init(|| {
            Help::new(
                lang,
                include_str!("../../../ayuda/fichas.md"),
                include_str!("../../../ayuda/temas.txt"),
            )
        }),
        Lang::En => EN.get_or_init(|| {
            Help::new(
                lang,
                include_str!("../../../ayuda/fichas.en.md"),
                include_str!("../../../ayuda/temas.en.txt"),
            )
        }),
    }
}

/// Palabras que no dicen de qué se habla.
const EMPTY_ES: &str = "a al algo ante aqui asi aun cada como con cual cuando de del desde donde e el ella ellos en entre era es esa ese eso esta este esto estoy ha han hasta hay he la las le les lo los mas me mi mis muy ni no nos o os para pero por porque que quien quiero se ser si sin sobre son su sus tan te tengo ti tiene tu tus un una uno unos y ya yo puedo puede hago hacer crypton cripton ver dime cosa q";

const EMPTY_EN: &str = "a about all am an and any are as at be been but by can cannot could did do does doesn doing don for from get gets give go got had has have he her him his how if in into is isn it its just ll me my no not of on or our please re say says she should so some someone tell than that the their them then there these they thing this to too up ve want was we what when where which who why will with won would you your crypton";

/// Formas distintas de decir lo mismo.
fn same(lang: Lang, word: &str) -> &str {
    if lang == Lang::En {
        return match word {
            "credential" | "passphrase" | "passwd" | "pwd" | "passcode" => "password",
            "pendrive" | "stick" | "flash" | "thumb" => "usb",
            "encipher" => "encrypt",
            "unencrypted" => "plain",
            "decipher" => "decrypt",
            "phone" | "mobile" | "cellphone" | "smartphone" => "iphone",
            "pc" | "laptop" | "machine" => "computer",
            "friend" => "contact",
            "screenshots" => "screenshot",
            "kaspersky" | "avast" => "antivirus",
            "erase" | "remove" | "removed" | "removing" => "delete",
            "photo" | "photos" | "pictures" | "pics" => "picture",
            "mail" | "mails" => "email",
            "login" => "sign",
            "licence" => "license",
            w => w,
        };
    }
    match word {
        "credencial" | "password" | "contrasenya" | "contrasena" | "clave" => "contraseña",
        "pendrive" | "pincho" | "memoria" => "usb",
        "encriptar" | "encripto" | "encriptado" => "cifrar",
        "desencriptar" | "desencripto" => "descifrar",
        "backup" | "respaldo" | "respaldar" => "copia",
        "movil" => "iphone",
        "ordenador" | "pc" | "portatil" => "equipo",
        "amigo" => "contacto",
        "pantallazo" => "captura",
        "kaspersky" | "avast" => "antivirus",
        w => w,
    }
}

/// En minúsculas y sin tildes; la «ñ» se conserva.
fn plain(text: &str) -> String {
    let fold = |c| match c {
        'á' | 'à' | 'ä' | 'â' => 'a',
        'é' | 'è' | 'ë' | 'ê' => 'e',
        'í' | 'ì' | 'ï' | 'î' => 'i',
        'ó' | 'ò' | 'ö' | 'ô' => 'o',
        'ú' | 'ù' | 'ü' | 'û' => 'u',
        'ç' => 'c',
        c => c,
    };
    text.to_lowercase().chars().map(fold).collect()
}

/// La palabra sin su terminación.
fn stem(lang: Lang, word: &str) -> String {
    const EN: [&str; 9] = ["ing", "ies", "ied", "ed", "es", "er", "s", "e", "y"];
    const ES: [&str; 22] = [
        "iendo", "ando", "ados", "adas", "idos", "idas", "ado", "ada", "ido", "ida", "ar", "er",
        "ir", "es", "as", "os", "an", "en", "s", "a", "e", "o",
    ];
    let endings: &[&str] = if lang == Lang::En { &EN } else { &ES };
    let chars = word.chars().count();
    let end = endings.iter().find(|e| word.ends_with(**e)).unwrap_or(&"");
    let keep = chars - end.len();
    let n = if keep >= 3 { keep } else { chars };
    word.chars().take(n.min(6)).collect()
}

fn split(text: &str) -> Vec<String> {
    plain(text)
        .split(|c: char| !matches!(c, 'a'..='z' | 'ñ' | '0'..='9'))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

fn words(lang: Lang, text: &str) -> Vec<String> {
    let empty = if lang == Lang::En { EMPTY_EN } else { EMPTY_ES };
    let useful = |w: &String| w.chars().count() > 1 && !empty.split(' ').any(|e| e == w);
    let all = split(text).into_iter().filter(useful);
    all.map(|w| stem(lang, &plain(same(lang, &w)))).collect()
}

/// Trozos de tres letras: comparan frases enteras aunque tengan faltas.
fn pieces(text: &str) -> HashSet<[char; 3]> {
    let s: Vec<char> = format!(" {} ", split(text).join(" ")).chars().collect();
    s.windows(3).map(|w| [w[0], w[1], w[2]]).collect()
}

fn alike(a: &HashSet<[char; 3]>, b: &HashSet<[char; 3]>) -> f64 {
    2.0 * a.intersection(b).count() as f64 / (a.len() + b.len()).max(1) as f64
}

/// ¿Se diferencian en una sola letra (cambiada, de más, de menos o cruzada)?
fn almost(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let i = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let (x, y) = (&a[i..], &b[i..]);
    let after = |s: &[char], n: usize| s.get(n..).unwrap_or_default().to_vec();
    after(x, 1) == after(y, 1)
        || x == after(y, 1)
        || after(x, 1) == y
        || (x.len() > 1
            && y.len() > 1
            && (x[0], x[1]) == (y[1], y[0])
            && after(x, 2) == after(y, 2))
}

fn parse(lang: Lang, md: &str) -> Vec<Card> {
    let md = format!("\n{}", md.replace('\r', ""));
    md.split("\n# ").skip(1).map(|b| card(lang, b)).collect()
}

fn card(lang: Lang, block: &str) -> Card {
    let mut lines = block.lines();
    let title = lines.next().unwrap_or_default().trim().to_owned();
    let (mut keys, mut phrases, mut see, mut text) = ("", "", vec![], vec![]);
    for l in lines {
        if let Some(k) = l.strip_prefix("claves: ") {
            keys = k;
        } else if let Some(p) = l.strip_prefix("frases: ") {
            phrases = p;
        } else if let Some(v) = l.strip_prefix("ver: ") {
            see = v.split(" | ").map(str::to_owned).collect();
        } else {
            text.push(l);
        }
    }
    let text = text.join("\n").trim().to_owned();
    let phrases: Vec<&str> = phrases.split(" | ").filter(|p| !p.is_empty()).collect();
    let mut weight = HashMap::new();
    for (part, n) in [
        (title.as_str(), 3.0),
        (keys, 3.0),
        (&phrases.join(" "), 2.0),
        (&text, 0.5),
    ] {
        for w in words(lang, part).into_iter().collect::<HashSet<_>>() {
            *weight.entry(w).or_insert(0.0) += n;
        }
    }
    Card {
        phrases: [title.as_str()]
            .into_iter()
            .chain(phrases)
            .map(pieces)
            .collect(),
        title,
        text,
        see,
        weight,
    }
}

impl Help {
    fn new(lang: Lang, cards: &str, topics: &str) -> Self {
        let topics = topics.lines().filter_map(|l| l.split_once(": "));
        Self {
            lang,
            cards: parse(lang, cards),
            topics: topics
                .map(|(t, c)| (t.into(), c.split(" | ").map(str::to_owned).collect()))
                .collect(),
        }
    }

    pub fn get(&self, title: &str) -> Option<&Card> {
        self.cards.iter().find(|c| c.title == title)
    }

    /// Fichas que responden a `question`, la mejor primero.
    pub fn search(&self, question: &str) -> Vec<&Card> {
        let total = self.cards.len() as f64;
        let mut times: HashMap<&str, f64> = HashMap::new();
        for w in self.cards.iter().flat_map(|c| c.weight.keys()) {
            *times.entry(w).or_insert(0.0) += 1.0;
        }
        let mut asked: HashMap<&str, f64> = HashMap::new();
        for w in words(self.lang, question) {
            if let Some((k, _)) = times.get_key_value(w.as_str()) {
                asked.insert(k, 1.0);
            } else if w.chars().count() > 3 {
                for k in times.keys() {
                    if k.chars().count() > 3 && almost(&w, k) {
                        asked.insert(k, 0.7);
                    }
                }
            }
        }
        let whole = pieces(question);
        let score = |c: &Card| {
            let by_word = asked.iter().map(|(w, n)| {
                let has = c.weight.get(*w).copied().unwrap_or(0.0);
                n * (1.0 + total / (1.0 + times[w])).ln() * has / (has + 1.5)
            });
            let like = c.phrases.iter().map(|p| alike(&whole, p));
            by_word.sum::<f64>() + 6.0 * (like.fold(0.0, f64::max) - 0.3).max(0.0)
        };
        let mut found: Vec<_> = self.cards.iter().map(|c| (score(c), c)).collect();
        found.retain(|(s, _)| *s >= MIN_SCORE);
        found.sort_by(|a, b| b.0.total_cmp(&a.0));
        found.into_iter().map(|(_, c)| c).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_card_is_in_one_topic_and_its_links_work() {
        for h in Lang::ALL.map(help_in) {
            assert!(h.cards.len() > 70 && h.topics.len() > 5);
            let listed: Vec<_> = h.topics.iter().flat_map(|(_, c)| c).collect();
            assert_eq!(listed.len(), h.cards.len());
            for c in &h.cards {
                assert_eq!(
                    listed.iter().filter(|t| **t == &c.title).count(),
                    1,
                    "{}",
                    c.title
                );
                assert!(!c.text.is_empty(), "{}", c.title);
                for s in &c.see {
                    assert!(h.get(s).is_some(), "«{}» enlaza a «{s}»", c.title);
                }
            }
        }
    }

    /// Lo mismo que `ayuda/probar.cjs`: el buscador no puede ser peor aquí.
    #[test]
    fn the_questions_find_their_card() {
        let es = include_str!("../../../ayuda/preguntas.json");
        let en = include_str!("../../../ayuda/preguntas.en.json");
        let read = |t| serde_json::from_str::<Vec<serde_json::Value>>(t).unwrap();
        let all = [(Lang::Es, read(es)), (Lang::En, read(en))];
        let mut wrong = vec![];
        for (lang, q) in all
            .iter()
            .flat_map(|(l, qs)| qs.iter().map(move |q| (*l, q)))
        {
            let ask = q["pregunta"].as_str().unwrap();
            let found = help_in(lang).search(ask);
            let titles: Vec<_> = found.iter().take(3).map(|c| c.title.as_str()).collect();
            let good = match &q["ficha"] {
                serde_json::Value::Null => titles.is_empty(),
                serde_json::Value::String(t) => titles.contains(&t.as_str()),
                many => many
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|t| titles.contains(&t.as_str().unwrap())),
            };
            if !good {
                wrong.push(format!("«{ask}»: {titles:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn strange_questions_do_no_harm() {
        for q in [
            "",
            " ",
            "ñ",
            "💥💥",
            "a\u{301}",
            "¿¿??",
            &"x".repeat(5000),
            "constructor",
        ] {
            help_in(Lang::Es).search(q);
            help_in(Lang::En).search(q);
        }
    }
}
