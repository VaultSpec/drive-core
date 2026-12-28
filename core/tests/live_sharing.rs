//! Sharing, removing someone (new keys for everything inside), links, roles and deleting for good, against a running
//! Drive API and a stand-in for Mail's key directory, with three accounts:
//! VSD_LIVE_DIR=<folder with alice.json, bob.json, carol.json and urls.json> cargo test --test live_sharing -- --ignored
//! The session files hold throwaway test accounts made for the run; they are never committed.

use std::io::Cursor;
use std::sync::Arc;

use vaultspec_drive_core::api::{Api, Node, Session};
use vaultspec_drive_core::drive::{Account, Drive, UploadTarget};
use vaultspec_drive_core::vsd::{Kind, Meta};
use vaultspec_drive_core::vsp::{key_from, unb64};
use vaultspec_drive_core::Error;

struct Fixed(String);
impl Session for Fixed {
    fn access_token(&self) -> String { self.0.clone() }
    fn renew(&self) -> Result<String, Error> { Err(Error::Setup("sign in again".into())) }
}

fn drive(name: &str) -> Drive {
    let dir = std::env::var("VSD_LIVE_DIR").expect("VSD_LIVE_DIR");
    let read = |f: &str| -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap()).unwrap() };
    let (s, urls) = (read(&format!("{name}.json")), read("urls.json"));
    let key = |n: &str| key_from(&unb64(s[n].as_str().unwrap()).unwrap()).unwrap();
    let api = Api::new(urls["drive"].as_str().unwrap(), urls["mail"].as_str().unwrap(), Arc::new(Fixed(s["token"].as_str().unwrap().into())));
    let address = s["account"]["addresses"][0]["address"].as_str().unwrap().to_string();
    Drive::new(api, Account { id: s["account"]["id"].as_str().unwrap().into(), email: address.clone(), addresses: vec![address] }, key("driveKey"), key("mailKey"))
}

fn file(d: &Drive, parent: &str, name: &str, data: &[u8]) -> Node {
    let meta = Meta { v: 1, name: name.into(), kind: Kind::File, media_type: Some("text/plain".into()), size: Some(data.len() as u64), modified: None };
    d.upload(UploadTarget::NewFile { parent: parent.into() }, meta, data.len() as u64, &mut Cursor::new(data), Some(b"thumb"), &mut |_| true).unwrap()
}

fn read(d: &Drive, node: &Node) -> Vec<u8> {
    let mut out = Vec::new();
    d.download(node, &mut out, &mut |_| true).unwrap();
    out
}

/// The shared folder as `who` sees it in Shared with me, and the file named `name` inside it.
fn shared_file(who: &Drive, folder: &str, name: &str) -> Option<Node> {
    let shared = who.shared_with_me().unwrap();
    shared.iter().find(|(s, _)| s.node_id == folder)?;
    who.children(folder).unwrap().into_iter().find(|i| i.meta.name == name).map(|i| i.node)
}

#[test]
#[ignore]
fn removing_someone_gives_everything_inside_new_keys() {
    let (alice, bob, carol) = (drive("alice"), drive("bob"), drive("carol"));
    let (root, _) = alice.start().unwrap();
    bob.start().unwrap();
    carol.start().unwrap();

    // Alice's folder, a folder inside it, and files at both levels (one in Trash)
    let folder = alice.create_folder(&root.id, "Team").unwrap().node;
    let inner = alice.create_folder(&folder.id, "Inner").unwrap().node;
    let top_file = file(&alice, &folder.id, "plan.txt", b"version one");
    let deep_file = file(&alice, &inner.id, "deep.txt", b"deep inside");
    let binned = file(&alice, &folder.id, "old.txt", b"in the bin");
    alice.trash(&binned.id).unwrap();

    let bob_address = bob.account.email.clone();
    let carol_address = carol.account.email.clone();
    let to_bob = alice.share_with(&folder.id, &bob_address, "view").unwrap();
    let to_carol = alice.share_with(&folder.id, &carol_address, "view").unwrap();
    let link_url = alice.create_link("https://drive.test", &deep_file.id, None, None, Some(5)).unwrap();
    assert!(link_url.contains('#'));

    // Both open what was shared
    assert_eq!(read(&bob, &shared_file(&bob, &folder.id, "plan.txt").expect("bob sees it")), b"version one");
    assert_eq!(read(&carol, &shared_file(&carol, &folder.id, "plan.txt").expect("carol sees it")), b"version one");

    // Roles and link settings
    alice.set_role(&to_bob.id, "edit").unwrap();
    let link_of = |d: &Drive| d.sharing("https://drive.test").unwrap().1.into_iter().find(|l| l.node_id == deep_file.id).unwrap();
    alice.update_link(&link_of(&alice).id, Some("2099-01-01T00:00:00.000Z"), None).unwrap();
    let shares = alice.sharing("https://drive.test").unwrap().0;
    assert_eq!(shares.iter().find(|s| s.id == to_bob.id).unwrap().role, "edit");
    let link = link_of(&alice);
    assert_eq!(link.expires_at.as_deref().map(|e| &e[..10]), Some("2099-01-01"));
    assert_eq!(link.max_downloads, None, "a limit set to none is cleared");
    assert_eq!(link.url, link_url, "the link is the same one");

    // Remove Bob: the folder and all four items below it (Trash included) get new keys
    assert_eq!(alice.unshare(&to_bob.id).unwrap(), 5);
    assert_eq!(alice.finish_removals().unwrap(), 0, "nothing left waiting");
    let fresh_folder = alice.node_fresh(&folder.id).unwrap();
    assert_eq!(fresh_folder.key_epoch, folder.key_epoch + 1);
    assert!(!fresh_folder.rekey_needed);

    // Alice still reads the old versions (their keys are opened through the new ones) and writes new ones
    let alice_fresh = drive("alice");
    alice_fresh.start().unwrap();
    let top_now = alice_fresh.node_fresh(&top_file.id).unwrap();
    assert_eq!(read(&alice_fresh, &top_now), b"version one");
    assert_eq!(alice_fresh.thumbnail(&top_now).unwrap().as_deref(), Some(&b"thumb"[..]));
    assert_eq!(read(&alice_fresh, &alice_fresh.node_fresh(&deep_file.id).unwrap()), b"deep inside");
    let meta = Meta { v: 1, name: "plan.txt".into(), kind: Kind::File, media_type: Some("text/plain".into()), size: Some(11), modified: None };
    alice_fresh.upload(UploadTarget::NewVersion { file: top_file.id.clone() }, meta, 11, &mut Cursor::new(b"version two"), None, &mut |_| true).unwrap();

    // Carol's share was re-wrapped with the new key: she reads the new version
    let carol_again = drive("carol");
    carol_again.start().unwrap();
    assert_eq!(read(&carol_again, &shared_file(&carol_again, &folder.id, "plan.txt").expect("carol still has it")), b"version two");
    assert!(alice.sharing("https://drive.test").unwrap().0.iter().any(|s| s.id == to_carol.id));

    // Bob no longer has it
    let bob_again = drive("bob");
    bob_again.start().unwrap();
    assert!(bob_again.shared_with_me().unwrap().iter().all(|(s, _)| s.node_id != folder.id));

    // Deleting for good: one item, then the rest of Trash
    let used_before = alice_fresh.usage().unwrap().used;
    let usage = alice_fresh.erase(&binned.id).unwrap();
    assert!(usage.used < used_before, "its storage is freed");
    assert!(alice_fresh.trash_list().unwrap().is_empty());
    let spare = file(&alice_fresh, &root.id, "spare.txt", b"spare");
    alice_fresh.trash(&spare.id).unwrap();
    alice_fresh.empty_trash().unwrap();
    assert!(alice_fresh.trash_list().unwrap().is_empty());
    assert!(matches!(alice_fresh.erase(&spare.id), Err(Error::Http { status: 404 | 409, .. })));
}

#[test]
#[ignore]
fn an_upload_that_stopped_continues_where_it_left_off() {
    let alice = drive("alice");
    let (root, _) = alice.start().unwrap();
    let data: Vec<u8> = (0..9_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
    let meta = Meta { v: 1, name: "resumed.bin".into(), kind: Kind::File, media_type: Some("application/octet-stream".into()), size: Some(data.len() as u64), modified: None };
    let record = alice.start_upload(UploadTarget::NewFile { parent: root.id.clone() }, meta.clone(), data.len() as u64).unwrap();

    // Stops after the first of three chunks (as if the connection dropped or the app closed)
    let stopped = alice.continue_upload(&record, &mut Cursor::new(&data), None, &mut |sent| sent < 4 * 1024 * 1024);
    assert!(matches!(stopped, Err(Error::Cancelled)));

    // A new session (as after a restart) finishes it from the same record; the first chunk isn't sent again
    let again = drive("alice");
    again.start().unwrap();
    let mut reads = 0u64;
    struct Counting<'a> { inner: Cursor<&'a Vec<u8>>, read: &'a mut u64 }
    impl std::io::Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { let n = self.inner.read(buf)?; *self.read += n as u64; Ok(n) }
    }
    impl std::io::Seek for Counting<'_> {
        fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> { self.inner.seek(to) }
    }
    let node = again.continue_upload(&record, &mut Counting { inner: Cursor::new(&data), read: &mut reads }, Some(b"thumb"), &mut |_| true).unwrap();
    assert_eq!(reads, data.len() as u64 - 4 * 1024 * 1024, "only the chunks that hadn't arrived were read and sent");
    assert_eq!(read(&again, &node), data);
    assert_eq!(again.open(&node).unwrap().meta.name, "resumed.bin");

    // Dropping one that won't be finished
    let dropped = again.start_upload(UploadTarget::NewFile { parent: root.id.clone() }, meta, data.len() as u64).unwrap();
    again.cancel_upload(&dropped).unwrap();
    assert!(again.continue_upload(&dropped, &mut Cursor::new(&data), None, &mut |_| true).is_err());
    again.cancel_upload(&dropped).unwrap();
}
