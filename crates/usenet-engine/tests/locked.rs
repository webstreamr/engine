//! Importing archives whose files are encrypted and headers aren't.

use std::path::PathBuf;
use usenet_engine::usenet::archive::Reason;
use usenet_engine::usenet::archive::crypto::Keys;
use usenet_engine::usenet::fetch::ProviderConfig;
use usenet_engine::usenet::import::Discs;
use usenet_engine::usenet::nzb::Nzb;
use usenet_engine::usenet::yenc::crc32;
use usenet_engine::{Engine, Options};

const PASSWORD: &str = "secret";
const SALT: [u8; 16] = [7; 16];
const KDF_LOG2: u8 = 4;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A RAR 5 number: seven bits a byte, padded to `width` bytes.
fn vint(n: usize, width: usize) -> Vec<u8> {
    (0..width)
        .map(|i| (n >> (7 * i)) as u8 & 0x7f | if i + 1 < width { 0x80 } else { 0 })
        .collect()
}

/// A RAR 5 header: its CRC, its size and its fields.
fn header(fields: &[u8]) -> Vec<u8> {
    let sized = [vint(fields.len(), 1), fields.to_vec()].concat();
    [crc32(&sized, 0).to_le_bytes().to_vec(), sized].concat()
}

/// Stores an encrypted `film.mkv`; `checked` adds the password check.
fn archive(checked: bool) -> Vec<u8> {
    let data = vec![0x5a; 200 << 10];
    let mut record = vec![1, 0, checked as u8, KDF_LOG2];
    record.extend(SALT);
    record.extend([9; 16]);
    if checked {
        record.extend(Keys::new(Some(PASSWORD)).rar5(&SALT, KDF_LOG2).unwrap().check);
    }
    let extra = [vint(record.len(), 1), record].concat();

    let mut file = vec![2, 0x01 | 0x02];
    file.extend(vint(extra.len(), 1));
    file.extend(vint(data.len(), 4));
    file.push(0);
    file.extend(vint(data.len(), 4));
    file.extend([0, 0, 1, 8]);
    file.extend(b"film.mkv");
    file.extend(extra);

    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    out.extend(header(&[1, 0, 0]));
    out.extend(header(&file));
    out.extend(data);
    out.extend(header(&[5, 0, 0]));
    out
}

/// Whether the archive's listing is streamable, and why its film isn't.
fn import(name: &str, checked: bool, password: Option<&str>) -> (bool, Option<Reason>) {
    let dir = std::env::temp_dir().join(format!("usenet-engine-locked-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let scratch = Scratch(dir);
    let path = |name: &str| scratch.0.join(name).to_str().unwrap().to_string();
    let (rar, store, nzb) = (path("film.rar"), path("store"), path("film.nzb"));
    std::fs::write(&rar, archive(checked)).unwrap();
    let args = [&rar, "--store", &store, "--nzb", &nzb, "--part", "64K"];
    nntp_server::post::run(&nntp_server::Args::parse(&args).unwrap()).unwrap();
    let args = ["--store", &store, "--listen", "127.0.0.1:0", "--quiet"];
    let addr = nntp_server::serve::start(&nntp_server::Args::parse(&args).unwrap()).unwrap();

    let provider = ProviderConfig {
        id: "only".into(),
        name: "only".into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        tls: false,
        tls_skip_verify: false,
        user: None,
        pass: None,
        connections: 2,
        priority: 0,
        backup: false,
        pipeline: 1,
    };
    let options = Options {
        memory: 64 << 20,
        ..Options::default()
    };
    let engine = Engine::start(vec![provider], options).unwrap();
    let nzb = Nzb::parse(&std::fs::read(&nzb).unwrap()).unwrap();
    let imported = engine.import(nzb, password, Discs::default()).unwrap();
    let inner = &imported.listing.files[0].inner;
    assert_eq!(inner.len(), 1, "{inner:?}");
    assert_eq!(inner[0].path, "film.mkv");
    assert_eq!(inner[0].layout.is_some(), inner[0].reason.is_none());
    (imported.listing.streamable, inner[0].reason)
}

#[test]
fn needs_a_password() {
    assert_eq!(import("none", true, None), (false, Some(Reason::Encrypted)));
    assert_eq!(import("none-unchecked", false, None), (false, Some(Reason::Encrypted)));
}

#[test]
fn needs_the_right_password() {
    assert_eq!(import("wrong", true, Some("guess")), (false, Some(Reason::BadPassword)));
}

#[test]
fn plays_with_the_password() {
    assert_eq!(import("right", true, Some(PASSWORD)), (true, None));
    assert_eq!(import("right-unchecked", false, Some(PASSWORD)), (true, None));
}
