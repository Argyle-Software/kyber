use pqc_kyber::{KYBER_90S, KYBER_K};
use std::fs::File;
use std::io::{prelude::*, BufReader};
use std::path::PathBuf;

/// One Known Answer Test as printed by the C reference implementation's
/// `test_vectors` program (six `Label: hex` lines per test).
#[derive(Debug)]
pub struct Kat {
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    pub ct: Vec<u8>,
    /// Shared secret from encapsulation ("Shared Secret B")
    pub ss: Vec<u8>,
    /// Shared secret from decapsulating `ct` ("Shared Secret A")
    pub ss_dec: Vec<u8>,
    /// Shared secret from decapsulating a random ciphertext
    /// ("Pseudorandom shared Secret A"), i.e. the implicit rejection key
    pub ss_rejected: Vec<u8>,
}

const LABELS: [&str; 6] = [
    "Public Key: ",
    "Secret Key: ",
    "Ciphertext: ",
    "Shared Secret B: ",
    "Shared Secret A: ",
    "Pseudorandom shared Secret A: ",
];

impl From<&[String]> for Kat {
    fn from(lines: &[String]) -> Self {
        let mut values = Vec::with_capacity(6);
        for (line, label) in lines.iter().zip(LABELS.iter()) {
            assert!(
                line.starts_with(label),
                "KAT file out of step: expected {:?}, got {:?}",
                label,
                &line[..line.len().min(40)]
            );
            values.push(decode_hex(&line[label.len()..]));
        }
        let mut values = values.into_iter();
        Kat {
            pk: values.next().unwrap(),
            sk: values.next().unwrap(),
            ct: values.next().unwrap(),
            ss: values.next().unwrap(),
            ss_dec: values.next().unwrap(),
            ss_rejected: values.next().unwrap(),
        }
    }
}

// Get KAT filename based on security level and if 90s mode
fn get_filename() -> String {
    let mut filename = match KYBER_K {
        2 => "tvecs512".to_string(),
        3 => "tvecs768".to_string(),
        4 => "tvecs1024".to_string(),
        _ => panic!("No security level set"),
    };
    if KYBER_90S {
        filename.push_str("-90s");
    }
    println!("Using KAT file: {}", &filename);
    filename
}

// Base dir
fn get_test_dir() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.extend(&["tests"]);
    path
}

// KAT path
fn get_kat_filepath() -> PathBuf {
    let mut path = get_test_dir();
    path.extend(&["KAT"]);
    path.extend(&[get_filename()]);
    path
}

fn load_file(filepath: PathBuf) -> File {
    File::open(filepath).expect("Error loading KAT file, see tests/KAT/readme.md")
}

fn parse_kats() -> Vec<String> {
    let file = load_file(get_kat_filepath());
    let buf = BufReader::new(file);
    buf.lines()
        .map(|l| l.expect("Unable to parse line"))
        .collect()
}

/// Packs chunks of lines into Kat structs
pub fn build_kats() -> Vec<Kat> {
    let lines = parse_kats();
    assert_eq!(lines.len() % 6, 0, "KAT file is not made of 6 line records");
    lines.chunks_exact(6).map(|c| c.into()).collect()
}

/// Decodes a hex string into a vector of bytes
pub fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("Hex string decoding"))
        .collect::<Vec<u8>>()
}
