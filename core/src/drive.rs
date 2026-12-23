//! One signed-in drive: opens keys down the tree, and lists, uploads, downloads, renames, moves and trashes,
//! the way the web app does (`web/src/live/drive.ts`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Mutex;

use rand::rngs::OsRng;
use serde_json::{json, Value};

use crate::api::{AddressKeyRecord, Api, Changes, DirectoryEntry, DriveInfo, Node, Revision, Usage};
use crate::vsd::{self, Kind, Meta, CHUNK_OVERHEAD, CHUNK_SIZE};
use crate::vsp::{b64, open, random, seal, Key, KeysJson, PrivateKeys, PublicKeys};
use crate::Error;

/// Who is signed in, from the account library.
#[derive(Clone, Debug)]
pub struct Account {
    pub id: String,
    /// The address that signs what this device writes (the account's main address).
    pub email: String,
}

struct AddressKey {
    address: String,
    keys: PrivateKeys,
    active: bool,
}

pub struct Drive {
    pub api: Api,
    pub account: Account,
    drive_key: Key,
    mail_key: Key,
    root_id: Mutex<Option<String>>,
    address_keys: Mutex<HashMap<String, AddressKey>>,
    /// Node keys opened so far, by node id (only the current epoch).
    keys: Mutex<HashMap<String, (u32, Key)>>,
    /// Nodes seen so far: what keys are opened from.
    nodes: Mutex<HashMap<String, Node>>,
    directory: Mutex<HashMap<String, Vec<PublicKeys>>>,
}

/// A node with its name and details opened.
#[derive(Clone, Debug)]
pub struct Item {
    pub node: Node,
    pub meta: Meta,
}

pub fn address_private_keys_label(address: &str) -> String {
    format!("vsm:v1:address-private-keys:{address}")
}

pub fn address_key_message(address: &str, public: &PublicKeys) -> Vec<u8> {
    [format!("vsm:v1:address-key:{}:", address.to_lowercase()).as_bytes(), &public.xwing, &public.ed25519, &public.mldsa65].concat()
}

pub fn new_id() -> String {
    let b: [u8; 16] = random(&mut OsRng);
    let mut b = b;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn now_iso() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    iso_from_unix_millis(d.as_millis() as i64)
}

/// `2026-12-23T10:00:00.000Z` from milliseconds since 1970 (no time zone database needed).
pub fn iso_from_unix_millis(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3600, rem % 3600 / 60, rem % 60, ms.rem_euclid(1000))
}

impl Drive {
    pub fn new(api: Api, account: Account, drive_key: Key, mail_key: Key) -> Self {
        Drive {
            api,
            account,
            drive_key,
            mail_key,
            root_id: Mutex::new(None),
            address_keys: Mutex::new(HashMap::new()),
            keys: Mutex::new(HashMap::new()),
            nodes: Mutex::new(HashMap::new()),
            directory: Mutex::new(HashMap::new()),
        }
    }

    /// Opens the drive (setting it up the first time, as the web does) and the address keys. Returns the root folder.
    pub fn start(&self) -> Result<(Node, Usage), Error> {
        self.load_address_keys()?;
        let info: DriveInfo = match self.api.drive("GET", "/v1/drive", None) {
            Ok(i) => i,
            Err(Error::Http { status: 404, .. }) => {
                let root_id = new_id();
                let root_key: Key = random(&mut OsRng);
                let meta = Meta { v: 1, name: "My files".into(), kind: Kind::Folder, media_type: None, size: None, modified: None };
                self.api.drive("PUT", "/v1/drive", Some(json!({
                    "rootId": root_id,
                    "rootKey": vsd::seal_root_key(&mut OsRng, &self.drive_key, &root_key, &self.account.id),
                    "meta": vsd::seal_meta(&mut OsRng, &root_key, &meta, &root_id),
                })))?
            }
            Err(e) => return Err(e),
        };
        let root = info.root;
        let key = vsd::open_root_key(&self.drive_key, root.node_key.as_ref().ok_or(Error::Damaged)?, &self.account.id)?;
        self.keys.lock().unwrap().insert(root.id.clone(), (root.key_epoch, key));
        *self.root_id.lock().unwrap() = Some(root.id.clone());
        self.remember(&root);
        Ok((root, info.usage))
    }

    pub fn root_id(&self) -> Result<String, Error> {
        self.root_id.lock().unwrap().clone().ok_or(Error::NotStarted)
    }

    fn load_address_keys(&self) -> Result<(), Error> {
        #[derive(serde::Deserialize)]
        struct Keys {
            keys: Vec<AddressKeyRecord>,
        }
        let Keys { keys } = self.api.mail("GET", "/v1/keys", None)?;
        let mut map = self.address_keys.lock().unwrap();
        for k in keys {
            let json: KeysJson = serde_json::from_slice(&open(&self.mail_key, &k.private_keys, &address_private_keys_label(&k.address))?)
                .map_err(|_| Error::Encoding)?;
            map.insert(k.id, AddressKey { address: k.address, keys: PrivateKeys::from_json(&json)?, active: k.active });
        }
        if !map.values().any(|k| k.active) {
            return Err(Error::Setup("Open VaultSpec Mail or Drive on the web once to finish setting up this account.".into()));
        }
        Ok(())
    }

    fn signer(&self) -> Result<(String, PrivateKeys), Error> {
        let map = self.address_keys.lock().unwrap();
        let k = map.values().find(|k| k.active && k.address == self.account.email).or_else(|| map.values().find(|k| k.active)).ok_or(Error::NotStarted)?;
        Ok((k.address.clone(), k.keys.clone()))
    }

    /// Who could have signed as this address: your own keys (old ones too), or the key it publishes now.
    fn author_keys(&self, address: &str) -> Vec<PublicKeys> {
        let own: Vec<PublicKeys> = self.address_keys.lock().unwrap().values().filter(|k| k.address == address).map(|k| k.keys.public()).collect();
        if !own.is_empty() {
            return own;
        }
        if let Some(k) = self.directory.lock().unwrap().get(address) {
            return k.clone();
        }
        let found = self
            .api
            .mail::<DirectoryEntry>("GET", &format!("/v1/directory?address={}", urlencode(address)), None)
            .ok()
            .and_then(|d| PublicKeys::from_json(&d.public_keys).ok().filter(|p| p.verify(&address_key_message(address, p), &d.signature)))
            .into_iter()
            .collect::<Vec<_>>();
        self.directory.lock().unwrap().insert(address.into(), found.clone());
        found
    }

    // ─── Keys down the tree ──────────────────────────────────────────────────

    pub fn remember(&self, node: &Node) {
        let mut nodes = self.nodes.lock().unwrap();
        if let Some(old) = nodes.get(&node.id) {
            if old.parent_id != node.parent_id || old.key_epoch != node.key_epoch || old.node_key != node.node_key {
                self.keys.lock().unwrap().remove(&node.id);
            }
        }
        nodes.insert(node.id.clone(), node.clone());
    }

    pub fn forget(&self, id: &str) {
        self.nodes.lock().unwrap().remove(id);
        self.keys.lock().unwrap().remove(id);
    }

    fn node(&self, id: &str) -> Result<Node, Error> {
        if let Some(n) = self.nodes.lock().unwrap().get(id) {
            return Ok(n.clone());
        }
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("GET", &format!("/v1/nodes/{id}"), None)?;
        self.remember(&node);
        Ok(node)
    }

    /// The node's current key, opened with its parent's (and so on up to the root).
    pub fn key_of(&self, id: &str) -> Result<Key, Error> {
        if let Some((_, k)) = self.keys.lock().unwrap().get(id) {
            return Ok(*k);
        }
        let n = self.node(id)?;
        let parent = n.parent_id.clone().ok_or(Error::Damaged)?;
        let parent_key = self.key_of(&parent)?;
        let key = vsd::open_node_key(&parent_key, n.node_key.as_ref().ok_or(Error::Damaged)?, &n.id, &parent)?;
        self.keys.lock().unwrap().insert(n.id.clone(), (n.key_epoch, key));
        Ok(key)
    }

    pub fn open(&self, node: &Node) -> Result<Item, Error> {
        self.remember(node);
        let key = self.key_of(&node.id)?;
        Ok(Item { node: node.clone(), meta: vsd::open_meta(&key, node.meta.as_ref().ok_or(Error::Damaged)?, &node.id)? })
    }

    // ─── Reading the tree ────────────────────────────────────────────────────

    pub fn children(&self, folder: &str) -> Result<Vec<Item>, Error> {
        #[derive(serde::Deserialize)]
        struct List {
            nodes: Vec<Node>,
        }
        let List { nodes } = self.api.drive("GET", &format!("/v1/folders/{folder}/children"), None)?;
        nodes.iter().map(|n| self.open(n)).collect()
    }

    pub fn changes(&self, since: u64) -> Result<Changes, Error> {
        self.api.drive("GET", &format!("/v1/changes?since={since}&limit=500"), None)
    }

    pub fn usage(&self) -> Result<Usage, Error> {
        self.api.drive("GET", "/v1/usage", None)
    }

    // ─── Changing it ─────────────────────────────────────────────────────────

    pub fn create_folder(&self, parent: &str, name: &str) -> Result<Item, Error> {
        let parent_key = self.key_of(parent)?;
        let parent_epoch = self.node(parent)?.key_epoch;
        let (id, key): (String, Key) = (new_id(), random(&mut OsRng));
        let meta = Meta { v: 1, name: name.into(), kind: Kind::Folder, media_type: None, size: None, modified: None };
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("POST", "/v1/folders", Some(json!({
            "id": id, "parentId": parent, "parentEpoch": parent_epoch,
            "nodeKey": vsd::seal_node_key(&mut OsRng, &parent_key, &key, &id, parent),
            "meta": vsd::seal_meta(&mut OsRng, &key, &meta, &id),
        })))?;
        self.keys.lock().unwrap().insert(id.clone(), (node.key_epoch, key));
        self.remember(&node);
        Ok(Item { node, meta })
    }

    /// A new name; everything else in the metadata stays as the server has it now.
    pub fn rename(&self, id: &str, name: &str) -> Result<Node, Error> {
        self.forget_node_only(id);
        let current = self.open(&self.node(id)?)?;
        self.set_meta(id, &Meta { name: name.into(), ..current.meta })
    }

    pub fn set_meta(&self, id: &str, meta: &Meta) -> Result<Node, Error> {
        let key = self.key_of(id)?;
        let epoch = self.node(id)?.key_epoch;
        self.patch(id, json!({ "meta": vsd::seal_meta(&mut OsRng, &key, meta, id), "keyEpoch": epoch }))
    }

    fn forget_node_only(&self, id: &str) {
        self.nodes.lock().unwrap().remove(id);
    }

    /// Moving re-seals only the node's key under its new folder.
    pub fn move_to(&self, id: &str, parent: &str) -> Result<Node, Error> {
        let key = self.key_of(id)?;
        let parent_key = self.key_of(parent)?;
        let parent_epoch = self.node(parent)?.key_epoch;
        self.patch(id, json!({ "parentId": parent, "parentEpoch": parent_epoch, "nodeKey": vsd::seal_node_key(&mut OsRng, &parent_key, &key, id, parent) }))
    }

    fn patch(&self, id: &str, body: Value) -> Result<Node, Error> {
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("PATCH", &format!("/v1/nodes/{id}"), Some(body))?;
        self.remember(&node);
        Ok(node)
    }

    pub fn trash(&self, id: &str) -> Result<Node, Error> {
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("POST", &format!("/v1/nodes/{id}/trash"), Some(json!({})))?;
        self.remember(&node);
        Ok(node)
    }

    // ─── Content ─────────────────────────────────────────────────────────────

    /// Uploads `size` bytes from `reader`, one 4 MiB chunk in memory at a time: a new file in `parent`, or (with
    /// `existing`) a new version of that file. `progress` gets the bytes sent so far.
    pub fn upload(&self, target: UploadTarget, meta: Meta, size: u64, reader: &mut dyn Read, thumbnail: Option<&[u8]>, progress: &mut dyn FnMut(u64)) -> Result<Node, Error> {
        let (signer_address, signer_keys) = self.signer()?;
        let rev = new_id();
        let count = vsd::chunk_count(size);
        let encrypted_size = size + (count * CHUNK_OVERHEAD) as u64;
        let (file_id, file_key, start) = match &target {
            UploadTarget::NewFile { parent } => {
                let parent_key = self.key_of(parent)?;
                let parent_epoch = self.node(parent)?.key_epoch;
                let (id, key): (String, Key) = (new_id(), random(&mut OsRng));
                let new_file = json!({
                    "parentId": parent, "parentEpoch": parent_epoch,
                    "nodeKey": vsd::seal_node_key(&mut OsRng, &parent_key, &key, &id, parent),
                    "meta": vsd::seal_meta(&mut OsRng, &key, &meta, &id),
                });
                (id.clone(), key, json!({ "revisionId": rev, "fileId": id, "size": encrypted_size, "chunkCount": count, "newFile": new_file }))
            }
            UploadTarget::NewVersion { file } => {
                let key = self.key_of(file)?;
                let epoch = self.node(file)?.key_epoch;
                (file.clone(), key, json!({ "revisionId": rev, "fileId": file, "size": encrypted_size, "chunkCount": count, "keyEpoch": epoch }))
            }
        };
        let _: Value = self.api.drive("POST", "/v1/uploads", Some(start))?;
        let result = self.send_chunks(&rev, &file_id, &file_key, size, count, reader, progress).and_then(|hashes| {
            let ck = vsd::content_key(&file_key, &file_id, &rev);
            let manifest = vsd::Manifest {
                v: 1,
                size,
                chunks: hashes.iter().map(|(s, h)| vsd::ChunkRef { size: *s, hash: h.clone() }).collect(),
                author: signer_address.clone(),
                created: now_iso(),
            };
            let (sealed, bytes) = vsd::seal_manifest(&mut OsRng, &ck, &manifest, &file_id, &rev);
            let mut commit = json!({
                "manifest": sealed,
                "signature": vsd::sign_revision(&signer_keys, &file_id, &rev, &bytes),
                "author": signer_address,
                "chunks": hashes.iter().map(|(_, h)| h.clone()).collect::<Vec<_>>(),
            });
            if let Some(t) = thumbnail {
                commit["thumbnail"] = serde_json::to_value(vsd::seal_thumbnail(&mut OsRng, &file_key, t, &file_id, &rev)).unwrap();
            }
            if matches!(target, UploadTarget::NewVersion { .. }) {
                commit["meta"] = serde_json::to_value(vsd::seal_meta(&mut OsRng, &file_key, &meta, &file_id)).unwrap();
            }
            #[derive(serde::Deserialize)]
            struct One {
                node: Node,
            }
            let One { node } = self.api.drive("POST", &format!("/v1/uploads/{rev}/commit"), Some(commit))?;
            Ok(node)
        });
        match result {
            Ok(node) => {
                self.keys.lock().unwrap().insert(node.id.clone(), (node.key_epoch, file_key));
                self.remember(&node);
                Ok(node)
            }
            Err(e) => {
                let _ = self.api.drive::<Value>("DELETE", &format!("/v1/uploads/{rev}"), None);
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_chunks(&self, rev: &str, file: &str, file_key: &Key, size: u64, count: usize, reader: &mut dyn Read, progress: &mut dyn FnMut(u64)) -> Result<Vec<(u64, String)>, Error> {
        let ck = vsd::content_key(file_key, file, rev);
        let mut hashes = Vec::with_capacity(count);
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut sent = 0u64;
        for i in 0..count {
            let want = (size - sent).min(CHUNK_SIZE as u64) as usize;
            reader.read_exact(&mut buf[..want]).map_err(|e| Error::Io(e.to_string()))?;
            let blob = vsd::encrypt_chunk(&mut OsRng, &ck, &buf[..want], file, rev, i, i + 1 == count)?;
            let hash = vsd::chunk_hash(&blob);
            #[derive(serde::Deserialize)]
            struct Url {
                url: String,
            }
            #[derive(serde::Deserialize)]
            struct Urls {
                urls: Vec<Url>,
            }
            let mut tries = 0;
            loop {
                let Urls { urls } = self.api.drive("POST", &format!("/v1/uploads/{rev}/urls"), Some(json!({ "chunks": [{ "index": i, "hash": hash }] })))?;
                match self.api.put_blob(&urls[0].url, &blob) {
                    Ok(()) => break,
                    Err(Error::Network(_)) if tries < 3 => tries += 1,
                    Err(e) => return Err(e),
                }
            }
            sent += want as u64;
            progress(sent);
            hashes.push((blob.len() as u64, hash));
        }
        Ok(hashes)
    }

    /// Writes the file's current version to `out`, checking the author's signature and every chunk first.
    pub fn download(&self, node: &Node, out: &mut dyn Write, progress: &mut dyn FnMut(u64)) -> Result<Meta, Error> {
        let item = self.open(node)?;
        let rref = node.revision.as_ref().ok_or(Error::Damaged)?;
        let r: Revision = self.api.drive("GET", &format!("/v1/revisions/{}", rref.id), None)?;
        let key = self.key_at(&node.id, r.key_epoch)?;
        let ck = vsd::content_key(&key, &node.id, &r.id);
        let (manifest, bytes) = vsd::open_manifest(&ck, &r.manifest, &node.id, &r.id)?;
        if manifest.author != r.author || !self.author_keys(&r.author).iter().any(|p| vsd::verify_revision(p, &node.id, &r.id, &bytes, &r.signature)) {
            return Err(Error::Unsigned(r.author));
        }
        #[derive(serde::Deserialize)]
        struct Url {
            index: usize,
            url: String,
        }
        #[derive(serde::Deserialize)]
        struct Urls {
            urls: Vec<Url>,
        }
        let n = manifest.chunks.len();
        let mut written = 0u64;
        for from in (0..n).step_by(16) {
            let indices: Vec<usize> = (from..(from + 16).min(n)).collect();
            let Urls { mut urls } = self.api.drive("POST", &format!("/v1/revisions/{}/urls", r.id), Some(json!({ "indices": indices })))?;
            urls.sort_by_key(|u| u.index);
            for u in urls {
                let blob = self.api.get_blob(&u.url, manifest.chunks[u.index].size)?;
                let plain = vsd::open_chunk(&ck, &manifest, &blob, &node.id, &r.id, u.index)?;
                out.write_all(&plain).map_err(|e| Error::Io(e.to_string()))?;
                written += plain.len() as u64;
                progress(written);
            }
        }
        if written != manifest.size {
            return Err(Error::Damaged);
        }
        Ok(item.meta)
    }

    pub fn thumbnail(&self, node: &Node) -> Result<Option<Vec<u8>>, Error> {
        let Some(r) = node.revision.as_ref().filter(|r| r.thumbnail) else { return Ok(None) };
        #[derive(serde::Deserialize)]
        struct T {
            thumbnail: crate::vsp::Envelope,
        }
        let T { thumbnail } = self.api.drive("GET", &format!("/v1/revisions/{}/thumbnail", r.id), None)?;
        Ok(Some(vsd::open_thumbnail(&self.key_at(&node.id, r.key_epoch)?, &thumbnail, &node.id, &r.id)?))
    }

    /// The file key a version was written with: the current key, or an earlier one opened through it.
    fn key_at(&self, id: &str, epoch: u32) -> Result<Key, Error> {
        let current = self.key_of(id)?;
        let current_epoch = self.node(id)?.key_epoch;
        if epoch == current_epoch {
            return Ok(current);
        }
        #[derive(serde::Deserialize)]
        struct Prior {
            epoch: u32,
            sealed: crate::vsp::Envelope,
        }
        #[derive(serde::Deserialize)]
        struct Priors {
            prior: Vec<Prior>,
        }
        let Priors { prior } = self.api.drive("GET", &format!("/v1/nodes/{id}/prior-keys"), None)?;
        let map: HashMap<u32, crate::vsp::Envelope> = prior.into_iter().map(|p| (p.epoch, p.sealed)).collect();
        vsd::key_for_epoch(&current, current_epoch, epoch, id, |e| map.get(&e).cloned())
    }

    /// Seals bytes with the drive key, for a device's own records (the sync engine's local state).
    pub fn seal_local(&self, data: &[u8], label: &str) -> crate::vsp::Envelope {
        seal(&mut OsRng, &self.drive_key, data, label)
    }

    /// Tests: drop every opened key and node, so the next read opens them again from the server.
    #[doc(hidden)]
    pub fn drive_reset_cache_for_test(&self) {
        self.nodes.lock().unwrap().clear();
        let root = self.root_id.lock().unwrap().clone();
        self.keys.lock().unwrap().retain(|id, _| Some(id) == root.as_ref());
    }

    pub fn fingerprint(&self) -> String {
        b64(&crate::vsp::sha256(&self.drive_key)[..8])
    }
}

pub enum UploadTarget {
    NewFile { parent: String },
    NewVersion { file: String },
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
