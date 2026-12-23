//! Compara las reglas de Guardian con un modelo que elige la causa principal
//! entre las que ellas han detectado (propuesta de la etapa 4, § 8).
//!
//! ```text
//! crypton-assistant-bench                              solo las reglas
//! crypton-assistant-bench <crypton-cage> <carpeta> <programa> <modelo> [n]
//! ```
//!
//! La carpeta contiene el programa y el modelo. Todo se ejecuta en el recinto
//! de `crypton-sandbox`. Con `n`, solo los `n` primeros casos con varias causas.
#![allow(clippy::print_stdout)]

mod cases;
mod fresh;

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crypton_guardian::{advise, Advice, Cause, Proposal};
use crypton_sandbox::{run, Limits, Request};

use cases::Case;

struct Model {
    helper: PathBuf,
    folder: PathBuf,
    program: PathBuf,
    file: String,
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let all = cases::all();
    rules("Reglas", &all);
    rules("Reglas, casos nuevos", &fresh::all());
    if let [helper, folder, program, file, rest @ ..] = args.as_slice() {
        let folder = PathBuf::from(folder);
        let model = Model {
            helper: helper.into(),
            program: folder.join(program),
            folder,
            file: file.to_string_lossy().into_owned(),
        };
        let limit = rest
            .first()
            .and_then(|n| n.to_str()?.parse().ok())
            .unwrap_or(usize::MAX);
        measure(&all, &model, limit);
    }
}

fn rules(title: &str, all: &[Case]) {
    let mut score = [[0usize; 2]; 2];
    println!("## {title}\n");
    for (n, c) in all.iter().enumerate() {
        let found = advise(&c.evidence);
        let several = usize::from(found.len() > 1);
        score[several][0] += usize::from(found[0].cause == c.main);
        score[several][1] += 1;
        if found[0].cause != c.main {
            println!(
                "- caso {}: {} (correcta: {})",
                n + 1,
                found[0].cause.code(),
                c.main.code()
            );
        }
    }
    let [one, several] = score;
    if one[1] > 0 {
        println!("\nUna causa: {}.", ratio(one));
    }
    println!("\nVarias: {}.\n", ratio(several));
}

fn ratio([ok, total]: [usize; 2]) -> String {
    format!("{ok}/{total} ({:.0} %)", 100.0 * ok as f64 / total as f64)
}

/// Orden alfabético: el de las reglas ya sería una pista.
fn candidates(c: &Case) -> Vec<Advice> {
    let mut found = advise(&c.evidence);
    found.sort_by_key(|a| a.cause.code());
    found
}

fn answer(a: &Advice) -> String {
    let codes: Vec<_> = a.evidence.iter().map(|e| e.code()).collect();
    serde_json::json!({"cause": a.cause.code(), "action": a.action.code(), "evidence": codes})
        .to_string()
}

fn prompt(c: &Case, found: &[Advice]) -> String {
    let facts: Vec<_> = c
        .evidence
        .iter()
        .map(|e| format!("- {}", e.text()))
        .collect();
    let causes: Vec<_> = found
        .iter()
        .map(|a| format!("- {}: {}", a.cause.code(), a.cause.text()))
        .collect();
    format!(
        "<|im_start|>system\n\
         Eres el diagnóstico de CRYPTON, un programa de cifrado de archivos. Eliges la causa principal de los problemas observados.\n\
         Criterio:\n\
         1. Si un fallo explica otros, es el principal.\n\
         2. Si son independientes, va antes lo que impide fiarse del programa; luego, que alguien pueda haber entrado o manipulado datos; luego, lo que impide trabajar o puede perder datos; y al final, el mantenimiento.\n\
         3. Si se contradicen, el que encaja con más hechos.\n\
         Responde solo con el JSON de la causa elegida.<|im_end|>\n\
         <|im_start|>user\nHechos:\n{}\n\nCausas posibles:\n{}<|im_end|>\n\
         <|im_start|>assistant\n<think>\n\n</think>\n\n",
        facts.join("\n"),
        causes.join("\n")
    )
}

/// Gramática GBNF: solo puede escribir una de las respuestas válidas.
fn grammar(found: &[Advice]) -> String {
    let options: Vec<_> = found
        .iter()
        .map(|a| serde_json::Value::from(answer(a)).to_string())
        .collect();
    format!("root ::= {}", options.join(" | "))
}

fn ask(m: &Model, c: &Case) -> (Result<Cause, String>, Duration) {
    let found = candidates(c);
    let args: Vec<OsString> = [
        "-m",
        &m.folder.join(&m.file).to_string_lossy(),
        "-p",
        &prompt(c, &found),
        "--grammar",
        &grammar(&found),
        "-n",
        "160",
        "-c",
        "2048",
        "-t",
        "4",
        "--temp",
        "0",
        "--seed",
        "1",
        "--no-display-prompt",
        "--no-warmup",
        "-no-cnv",
        "--simple-io",
        "--color",
        "off",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let start = Instant::now();
    let out = run(&Request {
        helper: &m.helper,
        folder: &m.folder,
        program: &m.program,
        args: &args,
        private: &[],
        input: b"",
        limits: Limits {
            memory: 8 << 30,
            // Más que los 30 s exigidos, para saber también si acierta.
            time: Duration::from_secs(180),
            output: 4096,
        },
    });
    let took = start.elapsed();
    let cause = out.map_err(|e| e.to_string()).and_then(|out| {
        let text = String::from_utf8_lossy(&out);
        let text = text.trim().trim_end_matches("[end of text]").trim();
        Proposal::parse(text.as_bytes()).map_err(|_| format!("respuesta no válida: {text}"))?;
        found
            .iter()
            .find(|a| answer(a) == text)
            .map(|a| a.cause)
            .ok_or_else(|| format!("respuesta no esperada: {text}"))
    });
    (cause, took)
}

fn measure(all: &[Case], m: &Model, limit: usize) {
    println!(
        "## {}\n\n| Caso | Reglas | Modelo | Segundos |\n|---|---|---|---|",
        m.file
    );
    let several = all
        .iter()
        .enumerate()
        .filter(|(_, c)| advise(&c.evidence).len() > 1)
        .take(limit);
    let (mut ours, mut theirs, mut first, mut times) = ([0, 0], [0, 0], [0, 0], vec![]);
    for (n, c) in several {
        let (cause, took) = ask(m, c);
        let rules = advise(&c.evidence)[0].cause == c.main;
        let model = cause == Ok(c.main);
        for (s, ok) in [
            (&mut ours, rules),
            (&mut theirs, model),
            (&mut first, candidates(c)[0].cause == c.main),
        ] {
            s[0] += usize::from(ok);
            s[1] += 1;
        }
        let shown = match cause {
            Ok(cause) if model => format!("bien ({})", cause.code()),
            Ok(cause) => format!("**mal** ({})", cause.code()),
            Err(e) => format!("**fallo**: {e}"),
        };
        println!(
            "| {} | {} | {shown} | {:.1} |",
            n + 1,
            if rules { "bien" } else { "**mal**" },
            took.as_secs_f64()
        );
        times.push(took.as_secs_f64());
    }
    times.sort_by(f64::total_cmp);
    if let (Some(max), Some(mid)) = (times.last(), times.get(times.len() / 2)) {
        println!(
            "\nReglas: {}. Modelo: {}. Elegir siempre la primera por orden alfabético: {}.\n\
             Tiempo: mediana {mid:.1} s, máximo {max:.1} s.",
            ratio(ours),
            ratio(theirs),
            ratio(first)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Los casos nuevos no repiten ninguna combinación de los primeros.
    #[test]
    fn fresh_cases_are_new_and_well_formed() {
        let codes = |c: &Case| c.evidence.iter().map(|e| e.code()).collect::<Vec<_>>();
        let mut seen: HashSet<_> = cases::all().iter().map(codes).collect();
        let fresh = fresh::all();
        assert!(fresh.len() >= 45, "{}", fresh.len());
        for c in &fresh {
            assert!(seen.insert(codes(c)), "repetido: {:?}", c.evidence);
            let found = advise(&c.evidence);
            assert!(found.len() > 1, "{:?}", c.evidence);
            assert!(found.iter().any(|a| a.cause == c.main), "{:?}", c.evidence);
        }
    }
}
