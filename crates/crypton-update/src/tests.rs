use super::*;
use tempfile::TempDir;

fn v(s: &str) -> Version {
    s.parse().unwrap()
}

/// Paquete firmado de la versión `ver` con un «binario» cuyo contenido
/// depende de la versión.
fn package(key: &ReleaseKey, ver: &str, min: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    let bin = d.path().join("bin").join("windows-x86_64");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("crypton.exe"), format!("binario {ver}")).unwrap();
    fs::create_dir_all(d.path().join("docs")).unwrap();
    fs::write(d.path().join("docs").join("LEEME.txt"), "guía").unwrap();
    write_release(d.path(), key, v(ver), v(min), 1_700_000_000).unwrap();
    d
}

fn exe(root: &Path) -> PathBuf {
    root.join("bin").join("windows-x86_64").join("crypton.exe")
}

#[test]
fn versions_parse_and_order() {
    assert!(v("0.10.0") > v("0.9.9"));
    assert_eq!(v("1.2.3").to_string(), "1.2.3");
    for bad in ["1.2", "1.2.3.4", "1..3", "a.b.c", "1.2.-3", "+1.2.3", ""] {
        assert!(bad.parse::<Version>().is_err(), "{bad}");
    }
    assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn release_key_roundtrip() {
    let k = ReleaseKey::generate();
    let k2 = ReleaseKey::from_text(k.to_text().expose()).unwrap();
    assert_eq!(k.public_key(), k2.public_key());
    assert!(ReleaseKey::from_text("otra cosa\n00").is_err());
}

#[test]
fn signed_package_verifies() {
    let key = ReleaseKey::generate();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let r = verify_medium(pkg.path(), Some(&key.public_key())).unwrap();
    assert!(r.is_trusted(), "{r:?}");
    assert_eq!(r.files_checked, 2);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // Sin clave de confianza: íntegro, pero no auténtico.
    let r = verify_medium(pkg.path(), None).unwrap();
    assert!(r.is_intact() && !r.is_trusted());
    // Otra clave: firma no válida.
    let other = ReleaseKey::generate();
    let r = verify_medium(pkg.path(), Some(&other.public_key())).unwrap();
    assert_eq!(r.signature, SignatureCheck::Invalid);
    assert!(!r.is_intact());
}

/// ST-04: un binario o el manifiesto modificados impiden la ejecución.
#[test]
fn st04_tampered_binary_or_manifest_blocks() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let running = v("1.0.0");

    let pkg = package(&key, "1.0.0", "1.0.0");
    assert!(matches!(
        startup_check_at(pkg.path(), &exe(pkg.path()), running, Some(&pk)).unwrap(),
        Startup::Intact(_)
    ));

    // Binario alterado.
    fs::write(exe(pkg.path()), "binario 1.0.0 con puerta trasera").unwrap();
    match startup_check_at(pkg.path(), &exe(pkg.path()), running, Some(&pk)).unwrap() {
        Startup::Blocked(r) => assert!(r.problems.iter().any(|p| p.contains("modificado"))),
        other => panic!("{other:?}"),
    }
    // Sin clave de confianza también se detecta (los resúmenes no cuadran).
    assert!(matches!(
        startup_check_at(pkg.path(), &exe(pkg.path()), running, None).unwrap(),
        Startup::Blocked(_)
    ));

    // Manifiesto alterado para que cuadre con el binario: la firma falla.
    let pkg = package(&key, "1.0.0", "1.0.0");
    fs::write(exe(pkg.path()), "binario malicioso").unwrap();
    let mpath = pkg.path().join(MANIFEST_PATH);
    let mut m: Manifest = serde_json::from_slice(&fs::read(&mpath).unwrap()).unwrap();
    let (h, size) = file_sha256(&exe(pkg.path())).unwrap();
    let f = m
        .files
        .iter_mut()
        .find(|f| f.path.starts_with("bin/"))
        .unwrap();
    f.sha256 = h;
    f.size = size;
    fs::write(&mpath, serde_json::to_string_pretty(&m).unwrap()).unwrap();
    match startup_check_at(pkg.path(), &exe(pkg.path()), running, Some(&pk)).unwrap() {
        Startup::Blocked(r) => assert_eq!(r.signature, SignatureCheck::Invalid),
        other => panic!("{other:?}"),
    }

    // Firma borrada.
    let pkg = package(&key, "1.0.0", "1.0.0");
    fs::remove_file(pkg.path().join(SIGNATURE_PATH)).unwrap();
    assert!(matches!(
        startup_check_at(pkg.path(), &exe(pkg.path()), running, Some(&pk)).unwrap(),
        Startup::Blocked(_)
    ));

    // Binario ausente del manifiesto o de otra versión.
    let pkg = package(&key, "1.0.0", "1.0.0");
    let stray = pkg.path().join("bin").join("crypton-otro.exe");
    fs::write(&stray, "x").unwrap();
    assert!(matches!(
        startup_check_at(pkg.path(), &stray, running, Some(&pk)).unwrap(),
        Startup::Blocked(_)
    ));
    assert!(matches!(
        startup_check_at(pkg.path(), &exe(pkg.path()), v("1.0.1"), Some(&pk)).unwrap(),
        Startup::Blocked(_)
    ));
}

/// Un programa que lee un archivo recién copiado no impide guardar la copia.
#[test]
fn rename_waits_for_a_busy_file() {
    let dir = tempfile::tempdir().unwrap();
    let (from, to) = (dir.path().join("a"), dir.path().join("b"));
    fs::create_dir(&from).unwrap();
    fs::write(from.join("x"), "x").unwrap();
    let busy = fs::File::open(from.join("x")).unwrap();
    if cfg!(windows) {
        assert!(fs::rename(&from, &to).is_err(), "el caso que se evita");
    }
    let reader = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(busy);
    });
    rename_dir(&from, &to).unwrap();
    reader.join().unwrap();
    assert!(to.join("x").is_file() && !from.exists());
}

/// La clasificación que usa Guardian coincide con lo que pasa en el medio.
#[test]
fn issues_match_the_medium() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let running = v("1.0.0");
    let check =
        |root: &Path, exe: &Path, running| match startup_check_at(root, exe, running, Some(&pk))
            .unwrap()
        {
            Startup::Intact(r) | Startup::Blocked(r) => r.issues,
            Startup::NotPortable => panic!("es un medio"),
        };
    let pkg = package(&key, "1.0.0", "1.0.0");
    let program = exe(pkg.path());
    assert_eq!(
        check(pkg.path(), &program, running),
        MediumIssues::default()
    );

    // Otro programa u otra versión.
    let bin = pkg.path().join("bin");
    let stray = bin.join("ajeno.exe");
    fs::write(&stray, "x").unwrap();
    fs::write(pkg.path().join("nota.txt"), "x").unwrap();
    let i = check(pkg.path(), &stray, running);
    assert!(i.program_mismatch);
    assert_eq!(i.unexpected, ["bin/ajeno.exe", "nota.txt"]);
    assert!(check(pkg.path(), &program, v("1.0.1")).program_mismatch);

    // Restos, archivo alterado y archivo ausente.
    fs::write(bin.join(format!("viejo{OLD_SUFFIX}")), "x").unwrap();
    fs::write(&program, "otro").unwrap();
    let i = check(pkg.path(), &program, running);
    assert_eq!((i.altered.len(), i.leftovers.len()), (1, 1));
    fs::remove_file(&program).unwrap();
    let i = check(pkg.path(), &program, running);
    assert_eq!((i.altered.len(), i.missing.len()), (0, 1));

    fs::write(pkg.path().join(MANIFEST_PATH), "{").unwrap();
    assert!(check(pkg.path(), &program, running).manifest_unreadable);
}

/// ST-05: fuera de `bin/`, los archivos inesperados se avisan.
#[test]
fn st05_unexpected_files_warn() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let bin = pkg.path().join("bin").join("windows-x86_64");
    // Lo que crean solos los exploradores de archivos.
    for inert in ["Thumbs.db", "desktop.ini", ".DS_Store", "._crypton"] {
        fs::write(bin.join(inert), "x").unwrap();
    }
    fs::write(pkg.path().join("autorun.inf"), "x").unwrap();
    fs::write(pkg.path().join(MANIFEST_DIR).join("extra.json"), "x").unwrap();
    let r = verify_medium(pkg.path(), Some(&pk)).unwrap();
    assert!(r.is_trusted(), "los añadidos avisan, no bloquean: {r:?}");
    let w = r.warnings.join("\n");
    assert!(w.contains("Thumbs.db") && w.contains("autorun.inf") && w.contains("extra.json"));

    // Marcador manipulado (configuración): se rechaza como dañado.
    fs::write(pkg.path().join(PORTABLE_MARKER), "{\"format\":\"otro\"}").unwrap();
    assert!(matches!(
        verify_medium(pkg.path(), Some(&pk)),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn manifest_rejects_unsafe_paths() {
    let key = ReleaseKey::generate();
    let mut m = build_manifest(
        package(&key, "1.0.0", "1.0.0").path(),
        v("1.0.0"),
        v("1.0.0"),
        0,
    )
    .unwrap();
    for bad in [
        "../evil",
        "bin/../../evil",
        "keystore/keystore.json",
        "bin",
        "bin//x",
        "bin/C:\\x",
        "/bin/x",
        "bin/x.crypton-new",
    ] {
        m.files[0].path = bad.into();
        assert!(m.validate().is_err(), "{bad}");
        assert!(key.sign(&m).is_err());
    }
    let mut m2 = build_manifest(
        package(&key, "1.0.0", "1.0.0").path(),
        v("1.0.0"),
        v("1.0.0"),
        0,
    )
    .unwrap();
    m2.min_version = "2.0.0".into();
    assert!(m2.validate().is_err(), "mínima posterior a la versión");
    m2.min_version = "1.0.0".into();
    m2.validate().unwrap();
    type Change = fn(&mut Manifest);
    let changes: [(&str, Change); 7] = [
        ("desordenado", |m| m.files.reverse()),
        ("formato", |m| m.format = "otro".into()),
        ("otro producto", |m| m.product = "otro".into()),
        ("sin archivos", |m| m.files.clear()),
        ("demasiados archivos", |m| {
            m.files = vec![m.files[0].clone(); MAX_MANIFEST_FILES + 1];
        }),
        ("resumen corto", |m| m.files[0].sha256 = "00".into()),
        ("resumen no hexadecimal", |m| {
            m.files[0].sha256 = "z".repeat(64);
        }),
    ];
    for (what, change) in changes {
        let mut m = m2.clone();
        change(&mut m);
        assert!(m.validate().is_err(), "{what}");
        assert!(key.sign(&m).is_err(), "{what}");
    }
}

#[test]
fn install_fresh_update_and_keep_data() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let usb = TempDir::new().unwrap();
    let dst = usb.path().join("CRYPTON");

    let r = install(
        package(&key, "1.0.0", "1.0.0").path(),
        &dst,
        &pk,
        InstallMode::Update,
    )
    .unwrap();
    assert!(r.fresh && r.recovery_saved && r.after.is_trusted());
    for d in DATA_DIRS {
        assert!(dst.join(d).is_dir());
    }
    // Datos del usuario.
    fs::write(
        dst.join("keystore").join("keystore.json"),
        "secreto cifrado",
    )
    .unwrap();
    fs::write(dst.join("containers").join("a.crp"), "datos").unwrap();

    // Actualización: la 1.1.0 quita la guía y la versión 1.0.0 queda bloqueada.
    let pkg11 = package(&key, "1.1.0", "1.1.0");
    fs::remove_file(pkg11.path().join("docs").join("LEEME.txt")).unwrap();
    write_release(pkg11.path(), &key, v("1.1.0"), v("1.1.0"), 0).unwrap();
    let r = install(pkg11.path(), &dst, &pk, InstallMode::Update).unwrap();
    assert_eq!(r.previous, Some(v("1.0.0")));
    assert_eq!(r.after.version, Some(v("1.1.0")));
    assert_eq!(r.after.floor, Some(v("1.1.0")));
    assert!(
        !dst.join("docs").join("LEEME.txt").exists(),
        "archivo retirado"
    );
    assert!(r.after.warnings.is_empty(), "{:?}", r.after.warnings);
    assert_eq!(fs::read_to_string(exe(&dst)).unwrap(), "binario 1.1.0");
    assert_eq!(
        fs::read_to_string(dst.join("keystore").join("keystore.json")).unwrap(),
        "secreto cifrado"
    );
    assert_eq!(
        fs::read_to_string(dst.join("containers").join("a.crp")).unwrap(),
        "datos"
    );
    // Recuperación: solo la versión instalada.
    assert!(dst.join(RECOVERY_DIR).join("1.1.0").is_dir());
    assert!(!dst.join(RECOVERY_DIR).join("1.0.0").exists());
    assert_eq!(
        recovery_package(&dst),
        Some(dst.join(RECOVERY_DIR).join("1.1.0"))
    );
}

/// ST-11: un paquete con firma no válida se rechaza sin tocar el medio.
#[test]
fn st11_invalid_signature_rejected_without_changes() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let usb = TempDir::new().unwrap();
    let dst = usb.path().join("CRYPTON");
    install(
        package(&key, "1.0.0", "1.0.0").path(),
        &dst,
        &pk,
        InstallMode::Update,
    )
    .unwrap();
    let before = snapshot(&dst);

    let attacker = ReleaseKey::generate();
    let evil = package(&attacker, "9.0.0", "9.0.0");
    assert!(matches!(
        install(evil.path(), &dst, &pk, InstallMode::Update),
        Err(Error::PackageRejected(_))
    ));
    let tampered = package(&key, "1.1.0", "1.0.0");
    fs::write(exe(tampered.path()), "alterado").unwrap();
    assert!(matches!(
        install(tampered.path(), &dst, &pk, InstallMode::Update),
        Err(Error::PackageRejected(_))
    ));
    assert_eq!(snapshot(&dst), before, "el medio no cambia");
}

/// ST-12: no se instala una versión anterior ni bloqueada.
#[test]
fn st12_rollback_rejected() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let usb = TempDir::new().unwrap();
    let dst = usb.path().join("CRYPTON");
    install(
        package(&key, "1.0.0", "1.0.0").path(),
        &dst,
        &pk,
        InstallMode::Update,
    )
    .unwrap();
    // La 1.2.0 declara mínima 1.1.0.
    install(
        package(&key, "1.2.0", "1.1.0").path(),
        &dst,
        &pk,
        InstallMode::Update,
    )
    .unwrap();
    let before = snapshot(&dst);
    for (ver, mode) in [
        ("1.0.0", InstallMode::Update),
        ("1.1.5", InstallMode::Update),
        ("1.2.0", InstallMode::Update),
        ("1.0.0", InstallMode::Repair),
    ] {
        let err = install(package(&key, ver, "1.0.0").path(), &dst, &pk, mode).unwrap_err();
        assert!(matches!(err, Error::PackageRejected(_)), "{ver}: {err}");
    }
    assert_eq!(snapshot(&dst), before);

    // Aunque alguien borre el manifiesto y copie a mano la 1.0.0, el
    // marcador la sigue bloqueando.
    let old = package(&key, "1.0.0", "1.0.0");
    fs::copy(old.path().join(MANIFEST_PATH), dst.join(MANIFEST_PATH)).unwrap();
    fs::copy(old.path().join(SIGNATURE_PATH), dst.join(SIGNATURE_PATH)).unwrap();
    fs::copy(exe(old.path()), exe(&dst)).unwrap();
    let r = verify_medium(&dst, Some(&pk)).unwrap();
    assert!(!r.is_intact());
    assert!(r.problems.iter().any(|p| p.contains("bloqueada")), "{r:?}");
}

/// RF-12: reparación del software dañado desde la copia del propio medio.
#[test]
fn repair_from_recovery_copy() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let usb = TempDir::new().unwrap();
    let dst = usb.path().join("CRYPTON");
    install(
        package(&key, "1.0.0", "1.0.0").path(),
        &dst,
        &pk,
        InstallMode::Update,
    )
    .unwrap();
    fs::write(dst.join("keystore").join("keystore.json"), "secreto").unwrap();
    fs::write(exe(&dst), "dañado").unwrap();
    fs::remove_file(dst.join("docs").join("LEEME.txt")).unwrap();
    assert!(!verify_medium(&dst, Some(&pk)).unwrap().is_intact());

    let rec = recovery_package(&dst).unwrap();
    let r = install(&rec, &dst, &pk, InstallMode::Repair).unwrap();
    assert!(r.after.is_trusted(), "{:?}", r.after);
    assert_eq!(fs::read_to_string(exe(&dst)).unwrap(), "binario 1.0.0");
    assert_eq!(
        fs::read_to_string(dst.join("keystore").join("keystore.json")).unwrap(),
        "secreto"
    );
    // La copia de recuperación sigue ahí y se puede volver a usar.
    assert!(recovery_package(&dst).is_some());
    // Repair con otra versión se rechaza.
    let pkg = package(&key, "1.1.0", "1.0.0");
    assert!(install(pkg.path(), &dst, &pk, InstallMode::Repair).is_err());
    // Y sin nada instalado no hay qué reparar: no se crea nada.
    let empty = usb.path().join("vacía");
    assert!(install(pkg.path(), &empty, &pk, InstallMode::Repair).is_err());
    assert!(!empty.exists());
}

#[test]
fn install_refuses_foreign_folder_and_cleans_leftovers() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let other = TempDir::new().unwrap();
    fs::write(other.path().join("mis-fotos.jpg"), "x").unwrap();
    assert!(install(pkg.path(), other.path(), &pk, InstallMode::Update).is_err());
    assert!(!other.path().join(PORTABLE_MARKER).exists());

    let usb = TempDir::new().unwrap();
    let dst = usb.path().join("CRYPTON");
    install(pkg.path(), &dst, &pk, InstallMode::Update).unwrap();
    // Restos de una instalación interrumpida: se avisan y se limpian.
    let left = with_suffix(&exe(&dst), OLD_SUFFIX);
    fs::write(&left, "viejo").unwrap();
    let r = verify_medium(&dst, Some(&pk)).unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("interrumpida")));
    cleanup_leftovers(&dst).unwrap();
    assert!(!left.exists());
}

fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = vec![];
    walk(root, root, &mut out);
    out.sort();
    out
}

/// Firma `m` tal cual y lo deja en el paquete.
fn resign(root: &Path, key: &ReleaseKey, m: &Manifest) {
    let (json, sig) = key.sign(m).unwrap();
    fs::write(root.join(MANIFEST_PATH), json).unwrap();
    fs::write(
        root.join(SIGNATURE_PATH),
        serde_json::to_string(&sig).unwrap(),
    )
    .unwrap();
}

#[test]
fn the_number_of_files_has_an_exact_limit() {
    let key = ReleaseKey::generate();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let mut m = build_manifest(pkg.path(), v("1.0.0"), v("1.0.0"), 0).unwrap();
    let file = |n: usize| ManifestFile {
        path: format!("bin/{n:06}"),
        sha256: "00".repeat(32),
        size: 0,
    };
    m.files = (0..MAX_MANIFEST_FILES).map(file).collect();
    m.validate().unwrap();
    m.files.push(file(MAX_MANIFEST_FILES));
    assert!(m.validate().is_err());
}

/// El tamaño y el resumen se exigen los dos.
#[test]
fn size_and_digest_must_both_match() {
    let key = ReleaseKey::generate();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let good = build_manifest(pkg.path(), v("1.0.0"), v("1.0.0"), 0).unwrap();
    type Change = fn(&mut ManifestFile);
    let changes: [Change; 2] = [|f| f.size += 1, |f| f.sha256 = "00".repeat(32)];
    for change in changes {
        let mut m = good.clone();
        change(&mut m.files[0]);
        resign(pkg.path(), &key, &m);
        let r = verify_medium(pkg.path(), Some(&key.public_key())).unwrap();
        assert!(!r.is_intact(), "{r:?}");
        assert_eq!(r.issues.altered, [m.files[0].path.clone()]);
    }
    resign(pkg.path(), &key, &good);
    let r = verify_medium(pkg.path(), Some(&key.public_key())).unwrap();
    assert!(r.is_trusted(), "{r:?}");
}

#[test]
fn large_files_are_hashed_whole() {
    let d = TempDir::new().unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let p = d.path().join("x");
    fs::write(&p, &data).unwrap();
    assert_eq!(
        file_sha256(&p).unwrap(),
        (hex::encode(hash::sha256(&data)), 200_000)
    );
}

#[test]
fn leftovers_never_enter_a_manifest() {
    let key = ReleaseKey::generate();
    let pkg = package(&key, "1.0.0", "1.0.0");
    for suffix in [NEW_SUFFIX, OLD_SUFFIX] {
        fs::write(with_suffix(&exe(pkg.path()), suffix), "x").unwrap();
    }
    let m = build_manifest(pkg.path(), v("1.0.0"), v("1.0.0"), 0).unwrap();
    assert_eq!(m.files.len(), 2, "{:?}", m.files);
}

#[test]
fn public_keys_have_one_text_form_and_their_own_id() {
    let (a, b) = (
        ReleaseKey::generate().public_key(),
        ReleaseKey::generate().public_key(),
    );
    let text = format!(" {}\n", hex::encode(a));
    assert_eq!(parse_public_key(&text).unwrap(), a);
    for bad in ["", "00", "zz", &"0".repeat(63), &"00".repeat(33)] {
        assert!(parse_public_key(bad).is_err(), "{bad}");
    }
    let id = key_id(&a);
    assert!(id.len() == 16 && hex::decode(&id).is_ok(), "{id}");
    assert_eq!(id, key_id(&a));
    assert_ne!(id, key_id(&b));
    // Una compilación sin clave no debe creer que tiene una.
    assert_eq!(
        embedded_release_key(),
        option_env!("CRYPTON_RELEASE_PUBKEY").map(|k| parse_public_key(k).unwrap())
    );
}

#[test]
fn same_dir_compares_the_real_folder() {
    let d = TempDir::new().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    assert!(same_dir(&a, &b.join("..").join("a")));
    assert!(!same_dir(&a, &b));
    assert!(!same_dir(&a, &d.path().join("no existe")));
}

/// Solo se insiste si el archivo está en uso, y no para siempre.
#[test]
fn rename_gives_up() {
    let d = TempDir::new().unwrap();
    let (from, to) = (d.path().join("a"), d.path().join("b"));
    let e = rename_dir(&from, &to).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    if cfg!(windows) {
        fs::create_dir(&from).unwrap();
        fs::write(from.join("x"), "x").unwrap();
        let _busy = fs::File::open(from.join("x")).unwrap();
        let e = rename_dir(&from, &to).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

/// Windows busca las DLL primero en la carpeta del programa: un archivo ajeno
/// en `bin/` se ejecutaría dentro de CRYPTON, así que bloquea.
#[test]
fn st05_foreign_files_next_to_the_program_block() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    for name in ["ajena.dll", "AJENA.DLL", "ajena.cfg", "raro"] {
        let pkg = package(&key, "1.0.0", "1.0.0");
        let stray = exe(pkg.path()).with_file_name(name);
        fs::write(&stray, "x").unwrap();
        let r = verify_medium(pkg.path(), Some(&pk)).unwrap();
        assert!(!r.is_intact(), "{name}: {r:?}");
        assert!(r.problems.iter().any(|p| p.contains(name)), "{r:?}");
        assert_eq!(r.issues.unexpected.len(), 1);
        assert!(matches!(
            startup_check_at(pkg.path(), &exe(pkg.path()), v("1.0.0"), Some(&pk)).unwrap(),
            Startup::Blocked(_)
        ));
        // Tampoco se instala desde ahí.
        let dst = TempDir::new().unwrap();
        assert!(matches!(
            install(pkg.path(), dst.path(), &pk, InstallMode::Update),
            Err(Error::PackageRejected(_))
        ));
        fs::remove_file(&stray).unwrap();
        assert!(verify_medium(pkg.path(), Some(&pk)).unwrap().is_trusted());
    }
}

/// Actualizar no borra lo que no conoce: se niega antes de tocar nada.
#[test]
fn install_refuses_a_medium_with_foreign_programs() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let dst = TempDir::new().unwrap();
    let old = package(&key, "1.0.0", "1.0.0");
    install(old.path(), dst.path(), &pk, InstallMode::Update).unwrap();
    fs::write(exe(dst.path()).with_file_name("ajena.dll"), "x").unwrap();
    let before = snapshot(dst.path());
    let new = package(&key, "1.1.0", "1.0.0");
    match install(new.path(), dst.path(), &pk, InstallMode::Update) {
        Err(Error::PackageRejected(m)) => assert!(m.contains("ajena.dll"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(snapshot(dst.path()), before, "el medio no cambia");
}

/// Un enlace preparado con el nombre del temporal no desvía la escritura.
#[test]
fn temporary_files_never_write_through_a_link() {
    let d = TempDir::new().unwrap();
    let victim = d.path().join("ajeno.txt");
    fs::write(&victim, "intacto").unwrap();
    let target = d.path().join("destino.txt");
    fs::hard_link(&victim, with_suffix(&target, NEW_SUFFIX)).unwrap();
    write_atomic(&target, b"nuevo").unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "intacto");
    assert_eq!(fs::read_to_string(&target).unwrap(), "nuevo");
}

/// Un manifiesto desmesurado se rechaza sin leerlo entero.
#[test]
fn oversized_manifest_is_rejected() {
    let key = ReleaseKey::generate();
    let pkg = package(&key, "1.0.0", "1.0.0");
    let f = fs::OpenOptions::new()
        .write(true)
        .open(pkg.path().join(MANIFEST_PATH))
        .unwrap();
    f.set_len(64 * 1024 * 1024).unwrap();
    drop(f);
    let r = verify_medium(pkg.path(), Some(&key.public_key())).unwrap();
    assert!(!r.is_intact());
    assert!(r.problems[0].contains("demasiado grande"), "{r:?}");
}

/// Carpeta que en realidad es otra. En Windows, una unión: no pide permisos.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let done = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");
    }
}

/// Un enlace saca la comprobación de la carpeta: hacia algo que puede cambiar
/// después o, en Windows, hacia un servidor que recibiría la sesión del usuario.
#[test]
fn links_inside_a_medium_are_not_followed() {
    let key = ReleaseKey::generate();
    let pk = key.public_key();
    let away = TempDir::new().unwrap();
    for (i, name) in ["bin", "docs", "bin/windows-x86_64", MANIFEST_DIR]
        .into_iter()
        .enumerate()
    {
        let pkg = package(&key, "1.0.0", "1.0.0");
        let moved = away.path().join(i.to_string());
        fs::rename(to_path(pkg.path(), name), &moved).unwrap();
        link_dir(&moved, &to_path(pkg.path(), name));
        let r = verify_medium(pkg.path(), Some(&pk)).unwrap();
        assert!(!r.is_intact(), "{name}: {r:?}");
        assert!(r.problems.iter().any(|p| p.contains("enlace")), "{r:?}");
        let dst = TempDir::new().unwrap();
        assert!(install(pkg.path(), dst.path(), &pk, InstallMode::Update).is_err());
        assert_eq!(snapshot(dst.path()), []);
    }

    // Aunque no esté en la lista.
    let pkg = package(&key, "1.0.0", "1.0.0");
    link_dir(away.path(), &to_path(pkg.path(), "docs/otros"));
    assert!(!verify_medium(pkg.path(), Some(&pk)).unwrap().is_intact());

    // Ni se instala a través de uno.
    let dst = TempDir::new().unwrap();
    install(pkg_1(&key).path(), dst.path(), &pk, InstallMode::Update).unwrap();
    let moved = away.path().join("destino");
    fs::rename(dst.path().join("docs"), &moved).unwrap();
    link_dir(&moved, &dst.path().join("docs"));
    let before = snapshot(&moved);
    let new = package(&key, "1.1.0", "1.0.0");
    assert!(install(new.path(), dst.path(), &pk, InstallMode::Update).is_err());
    assert_eq!(snapshot(&moved), before);
}

fn pkg_1(key: &ReleaseKey) -> TempDir {
    package(key, "1.0.0", "1.0.0")
}
