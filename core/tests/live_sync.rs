//! Two devices syncing one Drive folder, against the local stack:
//! VSD_LIVE=<session json> cargo test --features sync --test live_sync -- --ignored --nocapture
#![cfg(feature = "sync")]

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vaultspec_drive_core::api::{Api, Session};
use vaultspec_drive_core::drive::{Account, Drive, UploadTarget};
use vaultspec_drive_core::sync::Sync;
use vaultspec_drive_core::vsd::{Kind, Meta};
use vaultspec_drive_core::vsp::{key_from, unb64};
use vaultspec_drive_core::Error;

struct Fixed(String);
impl Session for Fixed {
    fn access_token(&self) -> String { self.0.clone() }
    fn renew(&self) -> Result<String, Error> { Err(Error::Setup("sign in again".into())) }
}

fn drive() -> Arc<Drive> {
    let s: serde_json::Value = serde_json::from_str(&fs::read_to_string(std::env::var("VSD_LIVE").unwrap()).unwrap()).unwrap();
    let key = |n: &str| key_from(&unb64(s[n].as_str().unwrap()).unwrap()).unwrap();
    let api = Api::new("http://localhost:8098", "http://localhost:8097", Arc::new(Fixed(s["token"].as_str().unwrap().into())));
    let account = Account { id: s["account"]["id"].as_str().unwrap().into(), email: s["account"]["addresses"][0]["address"].as_str().unwrap().into(), addresses: vec![s["account"]["addresses"][0]["address"].as_str().unwrap().into()] };
    let d = Drive::new(api, account, key("driveKey"), key("mailKey"));
    d.start().unwrap();
    Arc::new(d)
}

fn write(root: &Path, rel: &str, body: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn read(root: &Path, rel: &str) -> Option<Vec<u8>> {
    fs::read(root.join(rel)).ok()
}

#[test]
#[ignore]
fn two_devices_stay_the_same() {
    let d = drive();
    let root = d.root_id().unwrap();
    let folder = d.create_folder(&root, &format!("Sync test {}", &vaultspec_drive_core::drive::new_id()[..8])).unwrap().node.id;
    let tmp = std::env::temp_dir().join(format!("vsd-sync-{}", &folder[..8]));
    let (a_dir, b_dir) = (tmp.join("mac"), tmp.join("laptop"));
    let a = Sync::open(d.clone(), &a_dir, &folder, &tmp.join("mac.db"), "Mac").unwrap();
    let b = Sync::open(d.clone(), &b_dir, &folder, &tmp.join("laptop.db"), "Laptop").unwrap();

    // 1. Files and folders made on A reach B
    write(&a_dir, "notes.txt", b"first");
    write(&a_dir, "Photos/2026/beach.jpg", &vec![7u8; 5_000_000]);
    write(&a_dir, "Photos/2026/dog.jpg", &vec![9u8; 1000]);
    fs::create_dir_all(a_dir.join("Empty")).unwrap();
    let r = a.run(&mut ()).unwrap();
    assert_eq!(r.uploaded.len(), 3, "{r:?}");
    assert!(r.errors.is_empty(), "{r:?}");
    let r = b.run(&mut ()).unwrap();
    assert_eq!(r.downloaded.len(), 3, "{r:?}");
    assert_eq!(read(&b_dir, "Photos/2026/beach.jpg").unwrap(), vec![7u8; 5_000_000]);
    assert!(b_dir.join("Empty").is_dir());
    // Nothing changed: a pass does nothing
    assert!(!a.run(&mut ()).unwrap().changed());
    assert!(!b.run(&mut ()).unwrap().changed());

    // 2. An edit on B reaches A as a new version
    std::thread::sleep(Duration::from_millis(20));
    write(&b_dir, "notes.txt", b"second, from the laptop");
    assert_eq!(b.run(&mut ()).unwrap().uploaded, vec!["notes.txt"]);
    assert_eq!(a.run(&mut ()).unwrap().downloaded, vec!["notes.txt"]);
    assert_eq!(read(&a_dir, "notes.txt").unwrap(), b"second, from the laptop");

    // 3. Both edit the same file: Drive's version keeps the name, the other is kept as a conflict copy everywhere
    std::thread::sleep(Duration::from_millis(20));
    write(&a_dir, "notes.txt", b"mac edit");
    write(&b_dir, "notes.txt", b"laptop edit");
    b.run(&mut ()).unwrap();
    let r = a.run(&mut ()).unwrap();
    assert_eq!(r.conflicts.len(), 1, "{r:?}");
    assert_eq!(read(&a_dir, "notes.txt").unwrap(), b"laptop edit");
    assert_eq!(read(&a_dir, &r.conflicts[0]).unwrap(), b"mac edit");
    assert!(r.conflicts[0].starts_with("notes (conflict copy, Mac, "));
    b.run(&mut ()).unwrap();
    assert_eq!(read(&b_dir, &r.conflicts[0]).unwrap(), b"mac edit");

    // 4. A folder renamed on A is moved, not sent again; B moves it too
    fs::rename(a_dir.join("Photos"), a_dir.join("Pictures")).unwrap();
    let r = a.run(&mut ()).unwrap();
    assert_eq!(r.moved, vec!["Photos → Pictures"], "{r:?}");
    assert!(r.uploaded.is_empty() && r.trashed_in_drive.is_empty(), "{r:?}");
    let r = b.run(&mut ()).unwrap();
    assert_eq!(r.moved, vec!["Photos → Pictures"], "{r:?}");
    assert!(r.downloaded.is_empty(), "{r:?}");
    assert!(b_dir.join("Pictures/2026/beach.jpg").is_file() && !b_dir.join("Photos").exists());
    // ... and a file moved into another folder on B
    fs::rename(b_dir.join("Pictures/2026/dog.jpg"), b_dir.join("dog.jpg")).unwrap();
    assert_eq!(b.run(&mut ()).unwrap().moved, vec!["Pictures/2026/dog.jpg → dog.jpg"]);
    assert_eq!(a.run(&mut ()).unwrap().moved, vec!["Pictures/2026/dog.jpg → dog.jpg"]);

    // 5. Deleted on A: goes to Drive's Trash, and B removes its copy
    fs::remove_file(a_dir.join("dog.jpg")).unwrap();
    assert_eq!(a.run(&mut ()).unwrap().trashed_in_drive, vec!["dog.jpg"]);
    assert_eq!(b.run(&mut ()).unwrap().removed_here, vec!["dog.jpg"]);
    assert!(!b_dir.join("dog.jpg").exists());

    // 6. A photo the phone uploaded (straight through the Drive API) appears on both
    let photo = vec![42u8; 300_000];
    let meta = Meta { v: 1, name: "IMG_0001.jpg".into(), kind: Kind::File, media_type: Some("image/jpeg".into()), size: Some(photo.len() as u64), modified: Some("2026-12-23T08:15:00.000Z".into()) };
    d.upload(UploadTarget::NewFile { parent: folder.clone() }, meta, photo.len() as u64, &mut Cursor::new(&photo), None, &mut |_| true).unwrap();
    assert_eq!(a.run(&mut ()).unwrap().downloaded, vec!["IMG_0001.jpg"]);
    assert_eq!(read(&a_dir, "IMG_0001.jpg").unwrap(), photo);
    let t = fs::metadata(a_dir.join("IMG_0001.jpg")).unwrap().modified().unwrap();
    assert_eq!(t.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis(), 1_798_013_700_000, "keeps the time it was taken");
    assert_eq!(b.run(&mut ()).unwrap().downloaded, vec!["IMG_0001.jpg"]);

    // 7. A folder put in Drive's Trash (on the web) disappears here when nothing inside changed
    let pictures = d.children(&folder).unwrap().into_iter().find(|i| i.meta.name == "Pictures").unwrap();
    d.trash(&pictures.node.id).unwrap();
    assert_eq!(a.run(&mut ()).unwrap().removed_here, vec!["Pictures"]);
    assert!(!a_dir.join("Pictures").exists());

    println!("sync test folder: {folder}; local copies in {}", tmp.display());
    d.trash(&folder).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}
