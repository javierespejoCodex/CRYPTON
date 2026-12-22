//! `crypton-bench`: mediciones iniciales de la etapa 1 (memoria técnica §15).
//!
//! Escribe un informe Markdown en la salida estándar. Se compila y ejecuta en
//! release: `cargo run --release -p crypton-bench -- [--quick]`.
//!
//! La memoria máxima se aproxima muestreando la memoria física del proceso
//! cada 2 ms; es una cota inferior del pico real.

#![allow(clippy::print_stdout)]

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypton_api::{Credential, Crypton, PlatformInfo, Profile};
use crypton_crypto::ed25519::Ed25519Secret;
use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::{kdf, rng};
use crypton_format::{
    decrypt, encrypt, DecryptionKey, EncryptOptions, RecipientKey, Signer, ENTRY_LEN,
    SIGNER_BOX_LEN, TRAILER_LEN,
};
use crypton_types::Fingerprint;

const MIB: u64 = 1024 * 1024;

/// Fuente de datos de tamaño fijo sin reservar memoria: el coste de cifrar no
/// depende del contenido.
struct Zeros(u64);

impl Read for Zeros {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.0) as usize;
        buf[..n].fill(0x5a);
        self.0 -= n as u64;
        Ok(n)
    }
}

/// Muestreador de memoria física del proceso.
struct PeakMem {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicUsize>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn rss() -> usize {
    memory_stats::memory_stats()
        .map(|m| m.physical_mem)
        .unwrap_or(0)
}

impl PeakMem {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicUsize::new(rss()));
        let (s, p) = (stop.clone(), peak.clone());
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                p.fetch_max(rss(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        Self {
            stop,
            peak,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.peak.load(Ordering::Relaxed).max(rss())
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn ms(d: Duration) -> String {
    format!("{:.0}", d.as_secs_f64() * 1000.0)
}

fn mib(bytes: usize) -> String {
    format!("{:.0}", bytes as f64 / MIB as f64)
}

fn throughput(bytes: u64, d: Duration) -> String {
    format!("{:.0}", bytes as f64 / MIB as f64 / d.as_secs_f64())
}

struct Party {
    fp: Fingerprint,
    x: X25519Secret,
    ed: Ed25519Secret,
}

fn party(tag: u8) -> Party {
    Party {
        fp: Fingerprint::from_bytes([tag; 32]),
        x: X25519Secret::generate(),
        ed: Ed25519Secret::generate(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let quick = std::env::args().any(|a| a == "--quick");
    let runs = if quick { 1 } else { 5 };
    let sizes: &[u64] = if quick {
        &[MIB, 16 * MIB]
    } else {
        &[MIB, 16 * MIB, 256 * MIB]
    };
    let tmp = tempfile::tempdir()?;
    let p = PlatformInfo::detect();
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());

    println!("# Mediciones de CRYPTON {}", env!("CARGO_PKG_VERSION"));
    println!();
    println!(
        "Plataforma: {} / {} · {} hilos · compilación release · {} repeticiones (mediana).",
        p.os, p.arch, threads, runs
    );
    println!();

    // ---- 1. Argon2id por perfil (D-09) ---------------------------------
    println!("## 1. Derivación de la credencial (Argon2id, D-09)");
    println!();
    println!("| Perfil | Memoria | Iteraciones | Hilos | Latencia (ms) | Memoria máx. del proceso (MiB) |");
    println!("|---|---|---|---|---|---|");
    for profile in [Profile::Desktop, Profile::Minimal] {
        let params = profile.argon2();
        let salt = rng::random_array::<16>()?;
        let mut times = vec![];
        let mem = PeakMem::start();
        for _ in 0..runs {
            let t = Instant::now();
            let _k = kdf::argon2id(b"credencial-de-medicion", &salt, &params)?;
            times.push(t.elapsed());
        }
        let peak = mem.finish();
        println!(
            "| {} | {} MiB | {} | {} | {} | {} |",
            if profile == Profile::Desktop {
                "desktop / portable"
            } else {
                "minimal"
            },
            params.m_cost_kib / 1024,
            params.t_cost,
            params.p_cost,
            ms(median(times)),
            mib(peak)
        );
    }
    println!();

    // ---- 2. Rendimiento del formato por tamaño de bloque (D-10) ---------
    let alice = party(1);
    let bob = party(2);
    let rk = [RecipientKey {
        fingerprint: bob.fp,
        x25519_public: bob.x.public_key(),
        xwing_public: None,
    }];
    let dk = [DecryptionKey {
        fingerprint: bob.fp,
        secret: &bob.x,
        xwing: None,
    }];
    println!("## 2. Cifrado y descifrado en memoria (coste criptográfico, D-10)");
    println!();
    println!("Sin disco: cifrado de datos generados a un búfer; descifrado y verificación de ese búfer. 64 MiB, un destinatario.");
    println!();
    println!("| Bloque | Firma | Cifrar (MiB/s) | Descifrar y verificar (MiB/s) |");
    println!("|---|---|---|---|");
    let mem_size = if quick { 16 * MIB } else { 64 * MIB };
    for &bs in &[4 * 1024u32, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024] {
        for signed in [false, true] {
            if signed && bs != 64 * 1024 {
                continue;
            }
            let opts = EncryptOptions {
                block_size: bs,
                signer: signed.then(|| Signer {
                    x25519_public: alice.x.public_key(),
                    xwing_digest: None,
                    ed25519: &alice.ed,
                }),
                ..EncryptOptions::default()
            };
            let mut buf = Vec::with_capacity(mem_size as usize + MIB as usize);
            let mut te = vec![];
            let mut td = vec![];
            for _ in 0..runs {
                buf.clear();
                let t = Instant::now();
                encrypt(Zeros(mem_size), &mut buf, &rk, &opts)?;
                te.push(t.elapsed());
                let t = Instant::now();
                decrypt(buf.as_slice(), io::sink(), &dk)?;
                td.push(t.elapsed());
            }
            println!(
                "| {} KiB | {} | {} | {} |",
                bs / 1024,
                if signed { "sí" } else { "no" },
                throughput(mem_size, median(te)),
                throughput(mem_size, median(td))
            );
        }
    }
    println!();

    println!("## 3. Cifrado y descifrado de archivos en disco (D-10)");
    println!();
    println!("Archivo en disco (cifrado: datos generados → archivo; descifrado: archivo → descarte). Un destinatario.");
    println!();
    println!("| Tamaño | Bloque | Firma | Cifrar (MiB/s) | Descifrar y verificar (MiB/s) | Memoria máx. (MiB) |");
    println!("|---|---|---|---|---|---|");
    let blocks: &[u32] = &[4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024];
    for &size in sizes {
        for &bs in blocks {
            for signed in [false, true] {
                if signed && bs != 64 * 1024 {
                    continue; // el coste de la firma no depende del bloque
                }
                let path = tmp.path().join("bench.crp");
                let opts = EncryptOptions {
                    block_size: bs,
                    signer: signed.then(|| Signer {
                        x25519_public: alice.x.public_key(),
                        xwing_digest: None,
                        ed25519: &alice.ed,
                    }),
                    ..EncryptOptions::default()
                };
                let mem = PeakMem::start();
                let mut te = vec![];
                let mut td = vec![];
                for _ in 0..runs {
                    let t = Instant::now();
                    let mut w = BufWriter::new(std::fs::File::create(&path)?);
                    encrypt(Zeros(size), &mut w, &rk, &opts)?;
                    w.flush()?;
                    drop(w);
                    te.push(t.elapsed());

                    let t = Instant::now();
                    let r = BufReader::new(std::fs::File::open(&path)?);
                    decrypt(r, io::sink(), &dk)?;
                    td.push(t.elapsed());
                }
                let peak = mem.finish();
                println!(
                    "| {} MiB | {} KiB | {} | {} | {} | {} |",
                    size / MIB,
                    bs / 1024,
                    if signed { "sí" } else { "no" },
                    throughput(size, median(te)),
                    throughput(size, median(td)),
                    mib(peak)
                );
            }
        }
    }
    println!();

    // ---- 3. Sobrecarga en bytes -----------------------------------------
    println!("## 4. Sobrecarga del contenedor");
    println!();
    println!("| Concepto | Bytes |");
    println!("|---|---|");
    println!("| Cabecera fija (sin firma) | 70 |");
    println!("| Por destinatario | {ENTRY_LEN} |");
    println!("| Por bloque (etiqueta AEAD) | 16 |");
    println!(
        "| Firma (remitente cifrado + firma cifrada) | {} |",
        4 + SIGNER_BOX_LEN + TRAILER_LEN
    );
    for (bs, label) in [(16 * 1024u64, "16 KiB"), (64 * 1024, "64 KiB")] {
        let blocks = (16 * MIB).div_ceil(bs);
        let over = 70 + ENTRY_LEN as u64 + 16 * blocks;
        println!(
            "| Total para 16 MiB, 1 destinatario, bloque {label} | {over} ({:.3} %) |",
            over as f64 * 100.0 / (16 * MIB) as f64
        );
    }
    println!();

    // ---- 4. Flujo completo por la API (CU-01 / CU-03) --------------------
    println!("## 5. Flujo completo por la API (autenticación + operación)");
    println!();
    println!("| Perfil | Operación | 16 MiB (ms) |");
    println!("|---|---|---|");
    for profile in [Profile::Desktop, Profile::Minimal] {
        let home = tmp.path().join(format!("home-{profile}"));
        let cred = Credential::new("credencial-de-medicion".into());
        let mut c = Crypton::init(&home, profile, &cred)?;
        c.create_identity(&cred, "Medicion")?;
        let input = tmp.path().join("in.bin");
        std::io::copy(&mut Zeros(16 * MIB), &mut std::fs::File::create(&input)?)?;
        let ct = tmp.path().join("in.crp");
        let out = tmp.path().join("out.bin");
        let mut te = vec![];
        let mut td = vec![];
        for _ in 0..runs {
            let _ = std::fs::remove_file(&ct);
            let _ = std::fs::remove_file(&out);
            let t = Instant::now();
            c.encrypt_file(&cred, &input, &ct, &["Medicion".into()], None, false)?;
            te.push(t.elapsed());
            let t = Instant::now();
            c.decrypt_file(&cred, &ct, &out, false)?;
            td.push(t.elapsed());
        }
        println!("| {profile} | cifrar | {} |", ms(median(te)));
        println!("| {profile} | descifrar | {} |", ms(median(td)));
    }
    println!();
    Ok(())
}
