//! Prueba de arquitectura (RNF-02, ST-16, ADR-0002).
//!
//! Comprueba con `cargo metadata` que cada módulo solo depende de los módulos
//! permitidos y que no hay ciclos. Un módulo nuevo sin regla hace fallar la
//! prueba: obliga a decidir (y documentar) sus dependencias.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

fn rules() -> BTreeMap<&'static str, &'static [&'static str]> {
    BTreeMap::from([
        ("crypton-types", &[][..]),
        // Llamadas al sistema con `unsafe` (ADR-0026): no conoce nada del producto.
        ("crypton-hardening", &[][..]),
        ("crypton-crypto", &["crypton-types"][..]),
        ("crypton-format", &["crypton-types", "crypton-crypto"][..]),
        (
            "crypton-platform",
            &["crypton-types", "crypton-hardening"][..],
        ),
        (
            "crypton-storage",
            &["crypton-types", "crypton-platform"][..],
        ),
        ("crypton-identity", &["crypton-types", "crypton-crypto"][..]),
        (
            "crypton-keystore",
            &[
                "crypton-types",
                "crypton-hardening",
                "crypton-crypto",
                "crypton-storage",
                "crypton-identity",
            ][..],
        ),
        (
            "crypton-auth",
            &[
                "crypton-types",
                "crypton-hardening",
                "crypton-crypto",
                "crypton-keystore",
            ][..],
        ),
        (
            "crypton-core",
            &[
                "crypton-types",
                "crypton-format",
                "crypton-keystore",
                "crypton-auth",
                "crypton-identity",
                "crypton-storage",
                "crypton-platform",
                "crypton-protocol",
            ][..],
        ),
        // La API expone también el medio portable (ADR-0014) y une el núcleo con
        // Guardian, que no se conocen entre sí (ADR-0024).
        (
            "crypton-api",
            &[
                "crypton-core",
                "crypton-guardian",
                "crypton-platform",
                "crypton-update",
            ][..],
        ),
        // Herramienta de publicación: firma manifiestos (no forma parte del
        // producto que se distribuye).
        (
            "crypton-release",
            &["crypton-types", "crypton-update", "crypton-platform"][..],
        ),
        // Lleva el token simulado (ADR-0019), que no protege nada: ningún módulo
        // del producto puede depender de él (solo como dependencia de desarrollo).
        (
            "crypton-testkit",
            &["crypton-types", "crypton-crypto", "crypton-identity"][..],
        ),
        ("crypton-cli", &["crypton-api"][..]),
        ("crypton-desktop", &["crypton-api"][..]),
        // Medición del asistente (paso 4.6): tampoco forma parte del producto.
        (
            "crypton-assistant-bench",
            &["crypton-guardian", "crypton-sandbox"][..],
        ),
        // Herramienta de medición: puede usar el formato y las primitivas
        // directamente para aislar costes, pero no forma parte del producto.
        (
            "crypton-bench",
            &[
                "crypton-types",
                "crypton-crypto",
                "crypton-format",
                "crypton-api",
            ][..],
        ),
        (
            "crypton-protocol",
            &["crypton-types", "crypton-crypto", "crypton-identity"][..],
        ),
        (
            "crypton-update",
            &["crypton-types", "crypton-crypto", "crypton-platform"][..],
        ),
        // Ejecuta programas hostiles: no conoce nada del producto (ADR-0025).
        ("crypton-sandbox", &[][..]),
        // Guardian NUNCA puede enlazar con keystore ni core (SC-07).
        (
            "crypton-guardian",
            &["crypton-types", "crypton-update", "crypton-platform"][..],
        ),
    ])
}

fn workspace_deps() -> BTreeMap<String, BTreeSet<String>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
            manifest,
        ])
        .output()
        .expect("ejecutar cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut map = BTreeMap::new();
    for p in v["packages"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap().to_owned();
        let deps = p["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            // solo dependencias normales y de compilación; las de desarrollo pueden usar testkit
            .filter(|d| d["kind"].as_str() != Some("dev"))
            .map(|d| d["name"].as_str().unwrap().to_owned())
            .filter(|n| n.starts_with("crypton-"))
            .collect();
        map.insert(name, deps);
    }
    map
}

#[test]
fn dependency_rules_are_respected() {
    let rules = rules();
    let deps = workspace_deps();
    let mut violations = vec![];
    for (krate, ds) in &deps {
        let Some(allowed) = rules.get(krate.as_str()) else {
            violations.push(format!("{krate}: módulo sin regla de dependencias"));
            continue;
        };
        for d in ds {
            if !allowed.contains(&d.as_str()) {
                violations.push(format!("{krate} → {d} no está permitido"));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "violaciones de arquitectura:\n{}",
        violations.join("\n")
    );
}

#[test]
fn no_dependency_cycles() {
    let deps = workspace_deps();
    fn visit(
        n: &str,
        deps: &BTreeMap<String, BTreeSet<String>>,
        path: &mut Vec<String>,
        done: &mut BTreeSet<String>,
    ) {
        if done.contains(n) {
            return;
        }
        assert!(
            !path.iter().any(|p| p == n),
            "ciclo: {} → {n}",
            path.join(" → ")
        );
        path.push(n.to_owned());
        for d in deps.get(n).into_iter().flatten() {
            visit(d, deps, path, done);
        }
        path.pop();
        done.insert(n.to_owned());
    }
    let mut done = BTreeSet::new();
    for k in deps.keys() {
        visit(k, &deps, &mut vec![], &mut done);
    }
}

#[test]
fn interfaces_do_not_touch_crypto_directly() {
    let deps = workspace_deps();
    for ui in ["crypton-cli", "crypton-desktop"] {
        if let Some(ds) = deps.get(ui) {
            assert_eq!(
                ds.iter().collect::<Vec<_>>(),
                vec!["crypton-api"],
                "{ui} solo puede usar la API"
            );
        }
    }
}

/// `crypton-crypto` es la única puerta a las bibliotecas criptográficas
/// (ADR-0004). `zeroize` solo borra memoria y se permite en todos.
#[test]
fn only_one_module_uses_crypto_libraries() {
    const LIBRARIES: [&str; 11] = [
        "chacha20poly1305",
        "hkdf",
        "hmac",
        "sha2",
        "argon2",
        "x25519-dalek",
        "ed25519-dalek",
        "curve25519-dalek",
        "x-wing",
        "ml-kem",
        "rand_core",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = 0;
    for group in ["crates", "apps", "tools"] {
        for dir in std::fs::read_dir(root.join(group)).unwrap() {
            let dir = dir.unwrap();
            let Ok(manifest) = std::fs::read_to_string(dir.path().join("Cargo.toml")) else {
                continue;
            };
            for line in manifest.lines() {
                let name = line.split(['.', '=', ' ']).next().unwrap_or("");
                if LIBRARIES.contains(&name) {
                    assert_eq!(dir.file_name(), "crypton-crypto", "{line}");
                    found += 1;
                }
            }
        }
    }
    assert!(found >= 8, "la prueba ya no encuentra las bibliotecas");
}

/// `unsafe` solo en `crypton-hardening` (ADR-0026): los demás heredan la regla
/// que lo prohíbe, y nada la relaja.
#[test]
fn only_one_module_may_use_unsafe() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workspace = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(workspace.contains("unsafe_code = \"forbid\""));
    let mut found = 0;
    for group in ["crates", "apps", "tools"] {
        for dir in std::fs::read_dir(root.join(group)).unwrap() {
            let dir = dir.unwrap();
            let Ok(manifest) = std::fs::read_to_string(dir.path().join("Cargo.toml")) else {
                continue;
            };
            let manifest = manifest.replace('\r', "");
            let inherits = manifest.contains("[lints]\nworkspace = true");
            assert_eq!(
                inherits,
                dir.file_name() != "crypton-hardening",
                "{:?}",
                dir.file_name()
            );
            found += 1;
        }
    }
    assert!(found >= 18, "la prueba ya no encuentra los módulos");
}
