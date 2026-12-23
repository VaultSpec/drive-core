//! Against a running Drive and Mail (the local stack): VSD_LIVE=<session json> cargo test --test live -- --ignored
//! The session file holds a local test account's token and keys; it is never committed.

use std::io::Cursor;
use std::sync::Arc;

use vaultspec_drive_core::api::{Api, Session};
use vaultspec_drive_core::drive::{Account, Drive, UploadTarget};
use vaultspec_drive_core::vsd::{Kind, Meta};
use vaultspec_drive_core::vsp::{key_from, unb64};
use vaultspec_drive_core::Error;

struct Fixed(String);
impl Session for Fixed {
    fn access_token(&self) -> String { self.0.clone() }
    fn renew(&self) -> Result<String, Error> { Err(Error::Setup("sign in again".into())) }
}

fn drive() -> Drive {
    let path = std::env::var("VSD_LIVE").expect("VSD_LIVE");
    let s: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let key = |n: &str| key_from(&unb64(s[n].as_str().unwrap()).unwrap()).unwrap();
    let api = Api::new("http://localhost:8098", "http://localhost:8097", Arc::new(Fixed(s["token"].as_str().unwrap().into())));
    let account = Account { id: s["account"]["id"].as_str().unwrap().into(), email: s["account"]["addresses"][0]["address"].as_str().unwrap().into(), addresses: vec![s["account"]["addresses"][0]["address"].as_str().unwrap().into()] };
    Drive::new(api, account, key("driveKey"), key("mailKey"))
}

#[test]
#[ignore]
fn reads_and_writes_what_the_web_wrote() {
    let d = drive();
    let (root, usage) = d.start().unwrap();
    assert!(usage.limit > 0);
    let names: Vec<String> = d.children(&root.id).unwrap().into_iter().map(|i| i.meta.name).collect();
    println!("root has: {names:?}");
    assert!(names.contains(&"photos".to_string()), "the web's folders open with the Rust keys");

    let folder = d.create_folder(&root.id, "From Rust").unwrap();
    let data: Vec<u8> = (0..9_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let meta = Meta { v: 1, name: "big.bin".into(), kind: Kind::File, media_type: Some("application/octet-stream".into()), size: Some(data.len() as u64), modified: Some("2026-12-23T12:00:00.000Z".into()) };
    let mut last = 0;
    let node = d.upload(UploadTarget::NewFile { parent: folder.node.id.clone() }, meta.clone(), data.len() as u64, &mut Cursor::new(&data), Some(b"not really a png"), &mut |n| { last = n; true }).unwrap();
    assert_eq!(last, data.len() as u64);
    assert_eq!(node.revision.as_ref().unwrap().chunk_count, 3);
    let mut back = Vec::new();
    assert_eq!(d.download(&node, &mut back, &mut |_| true).unwrap().name, "big.bin");
    assert!(back == data, "same bytes back");
    assert_eq!(d.thumbnail(&node).unwrap().unwrap(), b"not really a png");

    // A new version, then rename and move
    let v2 = b"second version".to_vec();
    let node = d.upload(UploadTarget::NewVersion { file: node.id.clone() }, Meta { size: Some(v2.len() as u64), ..meta.clone() }, v2.len() as u64, &mut Cursor::new(&v2), None, &mut |_| true).unwrap();
    let mut back = Vec::new();
    d.download(&node, &mut back, &mut |_| true).unwrap();
    assert_eq!(back, v2);
    let renamed = d.rename(&node.id, "renamed.txt").unwrap();
    assert_eq!(d.open(&renamed).unwrap().meta.size, Some(v2.len() as u64), "a rename keeps the new version's size");
    let small = d.upload(UploadTarget::NewFile { parent: folder.node.id.clone() }, Meta { v: 1, name: "hello.txt".into(), kind: Kind::File, media_type: Some("text/plain".into()), size: Some(5), modified: None }, 5, &mut Cursor::new(b"hello"), None, &mut |_| true).unwrap();
    let moved = d.move_to(&small.id, &root.id).unwrap();
    assert_eq!(moved.parent_id.as_deref(), Some(root.id.as_str()));
    d.drive_reset_cache_for_test();
    assert_eq!(d.open(&moved).unwrap().meta.name, "hello.txt", "opens after the move with keys from the server");
    let changes = d.changes(0).unwrap();
    assert!(changes.nodes.iter().any(|n| n.id == folder.node.id));
    println!("left for the web to check: folder {} with renamed.txt; hello.txt at the top", folder.node.id);
}
