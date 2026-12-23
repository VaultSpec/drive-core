//! spec/vsd-vectors.json is made by the web code; every port must open it.

use serde_json::Value;
use vaultspec_drive_core::vsd::{self, Meta};
use vaultspec_drive_core::vsp::{key_from, unb64, Envelope, KeysJson, PrivateKeys, PublicKeys, Signature};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../spec/vsd-vectors.json")).unwrap()
}
fn k(v: &Value) -> [u8; 32] {
    key_from(&unb64(v.as_str().unwrap()).unwrap()).unwrap()
}
fn b(v: &Value) -> Vec<u8> {
    unb64(v.as_str().unwrap()).unwrap()
}
fn env(v: &Value) -> Envelope {
    serde_json::from_value(v.clone()).unwrap()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn opens_the_tree_the_file_the_share_and_the_link() {
    let v = vectors();
    let ids = &v["ids"];
    let keys = &v["keys"];
    assert_eq!(vsd::open_root_key(&k(&keys["drive"]), &env(&v["tree"]["sealedRootKey"]), s(&ids["user"])).unwrap(), k(&keys["root"]));
    assert_eq!(vsd::open_node_key(&k(&keys["root"]), &env(&v["tree"]["sealedFolderKey"]), s(&ids["folder"]), s(&ids["root"])).unwrap(), k(&keys["folder"]));
    assert_eq!(vsd::open_node_key(&k(&keys["folder"]), &env(&v["tree"]["sealedFileKey"]), s(&ids["file"]), s(&ids["folder"])).unwrap(), k(&keys["file"]));
    let file_meta: Meta = serde_json::from_value(v["tree"]["fileMeta"].clone()).unwrap();
    assert_eq!(vsd::open_meta(&k(&keys["file"]), &env(&v["tree"]["sealedFileMeta"]), s(&ids["file"])).unwrap(), file_meta);
    assert_eq!(file_meta.name, "Résumé – final.pdf");
    let folder_meta: Meta = serde_json::from_value(v["tree"]["folderMeta"].clone()).unwrap();
    assert_eq!(vsd::open_meta(&k(&keys["folder"]), &env(&v["tree"]["sealedFolderMeta"]), s(&ids["folder"])).unwrap(), folder_meta);

    // A sealed node key is bound to its place: it doesn't open as another node or under another parent
    assert!(vsd::open_node_key(&k(&keys["folder"]), &env(&v["tree"]["sealedFileKey"]), s(&ids["folder"]), s(&ids["folder"])).is_err());

    let c = &v["content"];
    let (file, rev) = (s(&ids["file"]), s(&ids["revision"]));
    let blobs: Vec<Vec<u8>> = c["chunks"].as_array().unwrap().iter().map(b).collect();
    let data = vsd::decrypt_file(&k(&keys["file"]), &env(&c["sealedManifest"]), &blobs, file, rev).unwrap();
    assert_eq!(data, (0..c["size"].as_u64().unwrap()).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    assert_eq!(vsd::content_key(&k(&keys["file"]), file, rev), k(&c["contentKey"]));
    let mid = &c["middleChunk"];
    assert_eq!(vsd::decrypt_chunk(&k(&c["contentKey"]), &b(&mid["blob"]), file, rev, 0, false).unwrap(), b(&mid["plaintext"]));
    // ... and the same chunk claimed as the last one is refused (a file can't be cut short there)
    assert!(vsd::decrypt_chunk(&k(&c["contentKey"]), &b(&mid["blob"]), file, rev, 0, true).is_err());

    let (manifest, bytes) = vsd::open_manifest(&k(&c["contentKey"]), &env(&c["sealedManifest"]), file, rev).unwrap();
    assert_eq!(manifest.author, "asha@vaultspecmail.com");
    let public = PublicKeys::from_json(&serde_json::from_value::<KeysJson>(c["authorPublicKeys"].clone()).unwrap()).unwrap();
    let sig: Signature = serde_json::from_value(c["revisionSignature"].clone()).unwrap();
    assert!(vsd::verify_revision(&public, file, rev, &bytes, &sig));
    assert!(!vsd::verify_revision(&public, file, s(&ids["share"]), &bytes, &sig));
    assert_eq!(vsd::open_thumbnail(&k(&keys["file"]), &env(&c["sealedThumbnail"]), file, rev).unwrap(), b(&c["thumbnailPlaintext"]));

    let wrapped = serde_json::from_value(v["share"]["wrapped"].clone()).unwrap();
    assert_eq!(vsd::unwrap_share_key(&k(&v["share"]["recipientXwingSeed"]), &wrapped, s(&ids["share"])).unwrap(), k(&keys["folder"]));

    let l = &v["link"];
    let (link, secret) = vsd::parse_link_url(s(&l["url"])).unwrap();
    let kdf = serde_json::from_value(l["kdf"].clone()).unwrap();
    let pk = vsd::link_password_key(s(&l["password"]), &b(&l["salt"]), kdf).unwrap();
    let lk = vsd::link_key(&secret, &link, Some(&pk));
    assert_eq!(lk, k(&l["linkKey"]));
    assert_eq!(vsd::open_link_node_key(&lk, &env(&l["sealedNodeKey"]), &link, file).unwrap(), k(&keys["file"]));
}

#[test]
fn what_rust_writes_opens_again_and_its_signatures_verify() {
    let mut rng = rand::thread_rng();
    let file_key = [7u8; 32];
    let data: Vec<u8> = (0..(vsd::CHUNK_SIZE * 2 + 5)).map(|i| (i % 253) as u8).collect();
    let enc = vsd::encrypt_file(&mut rng, &file_key, &data, "f", "r", "me@vaultspecmail.com", "2026-12-23T00:00:00Z");
    assert_eq!(enc.blobs.len(), 3);
    assert_eq!(vsd::decrypt_file(&file_key, &enc.sealed_manifest, &enc.blobs, "f", "r").unwrap(), data);
    // Dropping the last chunk or swapping two is caught
    assert!(vsd::decrypt_file(&file_key, &enc.sealed_manifest, &enc.blobs[..2], "f", "r").is_err());
    let swapped = vec![enc.blobs[1].clone(), enc.blobs[0].clone(), enc.blobs[2].clone()];
    assert!(vsd::decrypt_file(&file_key, &enc.sealed_manifest, &swapped, "f", "r").is_err());
    let empty = vsd::encrypt_file(&mut rng, &file_key, &[], "f", "r2", "me", "t");
    assert_eq!(empty.blobs.len(), 1);
    assert_eq!(vsd::decrypt_file(&file_key, &empty.sealed_manifest, &empty.blobs, "f", "r2").unwrap(), Vec::<u8>::new());

    let keys = PrivateKeys { xwing: [1; 32], ed25519: [2; 32], mldsa65: [3; 32] };
    let sig = vsd::sign_revision(&keys, "f", "r", &enc.manifest_bytes);
    assert!(vsd::verify_revision(&keys.public(), "f", "r", &enc.manifest_bytes, &sig));
    let w = vsd::wrap_share_key(&mut rng, &keys.public().xwing, &file_key, "s", "k").unwrap();
    assert_eq!(vsd::unwrap_share_key(&keys.xwing, &w, "s").unwrap(), file_key);
    assert!(vsd::unwrap_share_key(&keys.xwing, &w, "other").is_err());

    // Older versions open after new keys: walk back through the sealed earlier keys
    let (k0, k1, k2) = ([10u8; 32], [11u8; 32], [12u8; 32]);
    let p0 = vsd::seal_prior_key(&mut rng, &k1, &k0, "n", 0);
    let p1 = vsd::seal_prior_key(&mut rng, &k2, &k1, "n", 1);
    let prior = |e| match e { 0 => Some(p0.clone()), 1 => Some(p1.clone()), _ => None };
    assert_eq!(vsd::key_for_epoch(&k2, 2, 0, "n", prior).unwrap(), k0);
}
