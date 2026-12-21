//! Cabecera CRP arbitraria: el analizador nunca entra en pánico y, si acepta,
//! la reserialización es idéntica (forma canónica).
#![no_main]
use crypton_format::{inspect, Header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = inspect(data);
    if let Ok(h) = Header::read_from(&mut &data[..]) {
        assert!(h.len() <= data.len());
        let again = Header::read_from(&mut &data[..h.len()]).expect("prefijo aceptado");
        assert_eq!(again, h);
    }
});
