//! One signed-in drive: opens keys down the tree, and lists, uploads, downloads, renames, moves and trashes,
//! the way the web app does (`web/src/live/drive.ts`).

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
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
    /// Every active address, the main one first.
    pub addresses: Vec<String>,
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
    /// Keys of things shared with you, opened from the share with your address key: the top of each share, where
    /// the walk up the tree stops (its parent is someone else's).
    share_keys: Mutex<HashMap<String, (u32, Key)>>,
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
            share_keys: Mutex::new(HashMap::new()),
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
        drop(map);
        self.ensure_address_keys()
    }

    /// The same as Mail and the web do the first time: every address gets keys, published with their own signature.
    fn ensure_address_keys(&self) -> Result<(), Error> {
        for address in self.account.addresses.clone() {
            if self.address_keys.lock().unwrap().values().any(|k| k.active && k.address == address) {
                continue;
            }
            let keys = PrivateKeys { xwing: random(&mut OsRng), ed25519: random(&mut OsRng), mldsa65: random(&mut OsRng) };
            let public = keys.public();
            let sealed = seal(&mut OsRng, &self.mail_key, &serde_json::to_vec(&keys.to_json()).unwrap(), &address_private_keys_label(&address));
            #[derive(serde::Deserialize)]
            struct Made {
                id: String,
            }
            let Made { id } = self.api.mail("PUT", &format!("/v1/addresses/{}/key", urlencode(&address)), Some(json!({
                "publicKeys": public.to_json(),
                "signature": keys.sign(&address_key_message(&address, &public)),
                "privateKeys": sealed,
            })))?;
            self.address_keys.lock().unwrap().insert(id, AddressKey { address, keys, active: true });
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
        if let Some((epoch, k)) = self.share_keys.lock().unwrap().get(id).copied() {
            if epoch == n.key_epoch {
                self.keys.lock().unwrap().insert(n.id.clone(), (epoch, k));
                return Ok(k);
            }
            // The owner gave it new keys: the share has to be opened again (shared_with_me)
            return Err(Error::Setup("Its keys were changed. Refresh Shared with me.".into()));
        }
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

    /// The node as the server has it now (and remembered for its keys).
    pub fn node_fresh(&self, id: &str) -> Result<Node, Error> {
        self.forget_node_only(id);
        self.node(id)
    }

    pub fn trash_list(&self) -> Result<Vec<Item>, Error> {
        #[derive(serde::Deserialize)]
        struct List {
            nodes: Vec<Node>,
        }
        let List { nodes } = self.api.drive("GET", "/v1/trash", None)?;
        nodes.iter().map(|n| self.open(n)).collect()
    }

    pub fn restore(&self, id: &str) -> Result<Node, Error> {
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("POST", &format!("/v1/nodes/{id}/restore"), Some(json!({})))?;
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

    /// Deletes something in Trash for good, with everything inside it; its storage is freed. Returns the usage now.
    pub fn erase(&self, id: &str) -> Result<Usage, Error> {
        #[derive(serde::Deserialize)]
        struct R {
            usage: Usage,
        }
        let R { usage } = self.api.drive("DELETE", &format!("/v1/nodes/{id}"), None)?;
        self.forget(id);
        Ok(usage)
    }

    /// Deletes everything in Trash for good. Returns the usage now.
    pub fn empty_trash(&self) -> Result<Usage, Error> {
        #[derive(serde::Deserialize)]
        struct R {
            usage: Usage,
        }
        let R { usage } = self.api.drive("DELETE", "/v1/trash", None)?;
        Ok(usage)
    }

    // ─── Content ─────────────────────────────────────────────────────────────

    /// Uploads `size` bytes from `reader`, one 4 MiB chunk in memory at a time: a new file in `parent`, or (with
    /// `existing`) a new version of that file. `progress` gets the bytes sent so far. If it fails, the unfinished
    /// upload is dropped; use `start_upload` and `continue_upload` for uploads that can pick up where they stopped.
    pub fn upload(&self, target: UploadTarget, meta: Meta, size: u64, reader: &mut dyn Read, thumbnail: Option<&[u8]>, progress: &mut dyn FnMut(u64) -> bool) -> Result<Node, Error> {
        let pending = self.begin(target, meta, size)?;
        let result = self
            .send_chunks(&pending.rev, &pending.file, &pending.key, size, pending.count, reader, progress)
            .and_then(|hashes| self.commit(&pending, &hashes, thumbnail));
        if result.is_err() {
            let _ = self.api.drive::<Value>("DELETE", &format!("/v1/uploads/{}", pending.rev), None);
        }
        result
    }

    /// Starts an upload that can be continued later, even after the app restarts: returns a record of it, sealed with
    /// the drive key, for the app to keep until `continue_upload` finishes it (the server drops unfinished uploads
    /// after a while).
    pub fn start_upload(&self, target: UploadTarget, meta: Meta, size: u64) -> Result<crate::vsp::Envelope, Error> {
        let p = self.begin(target, meta, size)?;
        let record = UploadRecord { v: 1, rev: p.rev, file: p.file, key: b64(&p.key), size: p.size, count: p.count, meta: p.meta, version: p.version };
        Ok(self.seal_local(&serde_json::to_vec(&record).expect("record serialises"), UPLOAD_LABEL))
    }

    /// Sends what the server doesn't have yet of an upload from `start_upload` (all of it the first time), reading
    /// the same bytes from `reader`, then finishes it. If it stops (no connection, or `progress` says stop), call
    /// it again later with the same record; `cancel_upload` drops it.
    pub fn continue_upload(&self, record: &crate::vsp::Envelope, reader: &mut dyn ReadSeek, thumbnail: Option<&[u8]>, progress: &mut dyn FnMut(u64) -> bool) -> Result<Node, Error> {
        let p = self.pending_from(record)?;
        #[derive(serde::Deserialize)]
        struct Stored {
            index: usize,
            hash: String,
        }
        #[derive(serde::Deserialize)]
        struct Status {
            stored: Vec<Stored>,
        }
        let Status { stored } = self.api.drive("GET", &format!("/v1/uploads/{}", p.rev), None)?;
        let have: HashMap<usize, String> = stored.into_iter().map(|c| (c.index, c.hash)).collect();
        let ck = vsd::content_key(&p.key, &p.file, &p.rev);
        let mut hashes = Vec::with_capacity(p.count);
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut sent = 0u64;
        for i in 0..p.count {
            let want = (p.size - sent).min(CHUNK_SIZE as u64) as usize;
            if let Some(hash) = have.get(&i) {
                // Already there: an earlier try sent it (its contents are checked when it's opened, like any chunk)
                hashes.push(((want + CHUNK_OVERHEAD) as u64, hash.clone()));
            } else {
                reader.seek(SeekFrom::Start(sent)).map_err(|e| Error::Io(e.to_string()))?;
                reader.read_exact(&mut buf[..want]).map_err(|e| Error::Io(e.to_string()))?;
                let blob = vsd::encrypt_chunk(&mut OsRng, &ck, &buf[..want], &p.file, &p.rev, i, i + 1 == p.count)?;
                let hash = vsd::chunk_hash(&blob);
                self.put_chunk(&p.rev, i, &hash, &blob)?;
                hashes.push((blob.len() as u64, hash));
            }
            sent += want as u64;
            if !progress(sent) {
                return Err(Error::Cancelled);
            }
        }
        self.commit(&p, &hashes, thumbnail)
    }

    /// Drops an upload from `start_upload` that won't be finished.
    pub fn cancel_upload(&self, record: &crate::vsp::Envelope) -> Result<(), Error> {
        let p = self.pending_from(record)?;
        match self.api.drive::<Value>("DELETE", &format!("/v1/uploads/{}", p.rev), None) {
            Ok(_) | Err(Error::Http { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn pending_from(&self, record: &crate::vsp::Envelope) -> Result<Pending, Error> {
        let r: UploadRecord = serde_json::from_slice(&open(&self.drive_key, record, UPLOAD_LABEL)?).map_err(|_| Error::Encoding)?;
        if r.v != 1 {
            return Err(Error::Version);
        }
        let key: Key = crate::vsp::unb64(&r.key)?.try_into().map_err(|_| Error::Damaged)?;
        Ok(Pending { rev: r.rev, file: r.file, key, size: r.size, count: r.count, meta: r.meta, version: r.version })
    }

    /// Tells the server about the upload (its space is held from now on).
    fn begin(&self, target: UploadTarget, meta: Meta, size: u64) -> Result<Pending, Error> {
        let rev = new_id();
        let count = vsd::chunk_count(size);
        let encrypted_size = size + (count * CHUNK_OVERHEAD) as u64;
        let (file, key, start, version) = match &target {
            UploadTarget::NewFile { parent } => {
                let parent_key = self.key_of(parent)?;
                let parent_epoch = self.node(parent)?.key_epoch;
                let (id, key): (String, Key) = (new_id(), random(&mut OsRng));
                let new_file = json!({
                    "parentId": parent, "parentEpoch": parent_epoch,
                    "nodeKey": vsd::seal_node_key(&mut OsRng, &parent_key, &key, &id, parent),
                    "meta": vsd::seal_meta(&mut OsRng, &key, &meta, &id),
                });
                (id.clone(), key, json!({ "revisionId": rev, "fileId": id, "size": encrypted_size, "chunkCount": count, "newFile": new_file }), false)
            }
            UploadTarget::NewVersion { file } => {
                let key = self.key_of(file)?;
                let epoch = self.node(file)?.key_epoch;
                (file.clone(), key, json!({ "revisionId": rev, "fileId": file, "size": encrypted_size, "chunkCount": count, "keyEpoch": epoch }), true)
            }
        };
        let _: Value = self.api.drive("POST", "/v1/uploads", Some(start))?;
        Ok(Pending { rev, file, key, size, count, meta, version })
    }

    /// Every chunk is in: the signed manifest makes the file (or its new version) appear.
    fn commit(&self, p: &Pending, hashes: &[(u64, String)], thumbnail: Option<&[u8]>) -> Result<Node, Error> {
        let (signer_address, signer_keys) = self.signer()?;
        let ck = vsd::content_key(&p.key, &p.file, &p.rev);
        let manifest = vsd::Manifest {
            v: 1,
            size: p.size,
            chunks: hashes.iter().map(|(s, h)| vsd::ChunkRef { size: *s, hash: h.clone() }).collect(),
            author: signer_address.clone(),
            created: now_iso(),
        };
        let (sealed, bytes) = vsd::seal_manifest(&mut OsRng, &ck, &manifest, &p.file, &p.rev);
        let mut commit = json!({
            "manifest": sealed,
            "signature": vsd::sign_revision(&signer_keys, &p.file, &p.rev, &bytes),
            "author": signer_address,
            "chunks": hashes.iter().map(|(_, h)| h.clone()).collect::<Vec<_>>(),
        });
        if let Some(t) = thumbnail {
            commit["thumbnail"] = serde_json::to_value(vsd::seal_thumbnail(&mut OsRng, &p.key, t, &p.file, &p.rev)).unwrap();
        }
        if p.version {
            commit["meta"] = serde_json::to_value(vsd::seal_meta(&mut OsRng, &p.key, &p.meta, &p.file)).unwrap();
        }
        #[derive(serde::Deserialize)]
        struct One {
            node: Node,
        }
        let One { node } = self.api.drive("POST", &format!("/v1/uploads/{}/commit", p.rev), Some(commit))?;
        self.keys.lock().unwrap().insert(node.id.clone(), (node.key_epoch, p.key));
        self.remember(&node);
        Ok(node)
    }

    /// Sends one encrypted chunk straight to storage, trying again a few times if the connection drops.
    fn put_chunk(&self, rev: &str, index: usize, hash: &str, blob: &[u8]) -> Result<(), Error> {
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
            let Urls { urls } = self.api.drive("POST", &format!("/v1/uploads/{rev}/urls"), Some(json!({ "chunks": [{ "index": index, "hash": hash }] })))?;
            match self.api.put_blob(&urls[0].url, blob) {
                Ok(()) => return Ok(()),
                Err(Error::Network(_)) if tries < 3 => tries += 1,
                Err(e) => return Err(e),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_chunks(&self, rev: &str, file: &str, file_key: &Key, size: u64, count: usize, reader: &mut dyn Read, progress: &mut dyn FnMut(u64) -> bool) -> Result<Vec<(u64, String)>, Error> {
        let ck = vsd::content_key(file_key, file, rev);
        let mut hashes = Vec::with_capacity(count);
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut sent = 0u64;
        for i in 0..count {
            let want = (size - sent).min(CHUNK_SIZE as u64) as usize;
            reader.read_exact(&mut buf[..want]).map_err(|e| Error::Io(e.to_string()))?;
            let blob = vsd::encrypt_chunk(&mut OsRng, &ck, &buf[..want], file, rev, i, i + 1 == count)?;
            let hash = vsd::chunk_hash(&blob);
            self.put_chunk(rev, i, &hash, &blob)?;
            sent += want as u64;
            if !progress(sent) {
                return Err(Error::Cancelled);
            }
            hashes.push((blob.len() as u64, hash));
        }
        Ok(hashes)
    }

    /// Writes the file's current version to `out`, checking the author's signature and every chunk first.
    pub fn download(&self, node: &Node, out: &mut dyn Write, progress: &mut dyn FnMut(u64) -> bool) -> Result<Meta, Error> {
        let mut written = 0u64;
        let v = self.verified_chunks(node, None, &mut |_, plain| {
            out.write_all(plain).map_err(|e| Error::Io(e.to_string()))?;
            written += plain.len() as u64;
            Ok(progress(written))
        })?;
        if written != v.manifest.size {
            return Err(Error::Damaged);
        }
        Ok(v.meta)
    }

    /// Writes one saved version of the file to `out`, checked like a download (an older version may be under an
    /// earlier key, opened through the current one). Returns its size.
    pub fn download_version(&self, node: &Node, revision: &str, out: &mut dyn Write, progress: &mut dyn FnMut(u64) -> bool) -> Result<u64, Error> {
        let mut written = 0u64;
        let v = self.verified_chunks(node, Some(revision), &mut |_, plain| {
            out.write_all(plain).map_err(|e| Error::Io(e.to_string()))?;
            written += plain.len() as u64;
            Ok(progress(written))
        })?;
        if written != v.manifest.size {
            return Err(Error::Damaged);
        }
        Ok(written)
    }

    /// A file's saved versions, newest first (the server keeps the newest few; `size` is the encrypted size, since
    /// each version's own size is sealed inside it).
    pub fn versions(&self, id: &str) -> Result<Vec<Version>, Error> {
        #[derive(serde::Deserialize)]
        struct List {
            revisions: Vec<Version>,
        }
        let List { revisions } = self.api.drive("GET", &format!("/v1/files/{id}/revisions"), None)?;
        Ok(revisions)
    }

    /// Makes an older version the current one again (needs edit access).
    pub fn restore_version(&self, id: &str, revision: &str) -> Result<Node, Error> {
        #[derive(serde::Deserialize)]
        struct R {
            node: Node,
        }
        let R { node } = self.api.drive("PUT", &format!("/v1/files/{id}/current"), Some(json!({ "revisionId": revision })))?;
        self.remember(&node);
        // The size shown with the name is in the file's own sealed record; bring it in line with the version now
        // current (its own size is sealed in its manifest, checked against its signature like a download)
        let r: Revision = self.api.drive("GET", &format!("/v1/revisions/{revision}"), None)?;
        let ck = vsd::content_key(&self.key_at(id, r.key_epoch)?, id, &r.id);
        let (manifest, bytes) = vsd::open_manifest(&ck, &r.manifest, id, &r.id)?;
        if manifest.author != r.author || !self.author_keys(&r.author).iter().any(|p| vsd::verify_revision(p, id, &r.id, &bytes, &r.signature)) {
            return Err(Error::Unsigned(r.author));
        }
        let mut meta = self.open(&node)?.meta;
        if meta.size == Some(manifest.size) && meta.modified.as_deref() == Some(manifest.created.as_str()) {
            return Ok(node);
        }
        meta.size = Some(manifest.size);
        meta.modified = Some(manifest.created.clone());
        self.set_meta(id, &meta)
    }

    /// Deletes a version that isn't the current one (owner only); its storage is freed.
    pub fn delete_version(&self, revision: &str) -> Result<(), Error> {
        let _: Value = self.api.drive("DELETE", &format!("/v1/revisions/{revision}"), None)?;
        Ok(())
    }

    /// Keeps the current version on this device for offline use: `data` gets the chunks exactly as stored (still
    /// encrypted with the file's content key), `record` what opens them, sealed with the drive key. Both are checked
    /// like a download first (signature, every chunk). Returns the revision kept.
    pub fn save_offline(&self, node: &Node, data: &mut dyn Write, progress: &mut dyn FnMut(u64) -> bool) -> Result<(String, crate::vsp::Envelope), Error> {
        let mut done = 0u64;
        let v = self.verified_chunks(node, None, &mut |blob, plain| {
            data.write_all(blob).map_err(|e| Error::Io(e.to_string()))?;
            done += plain.len() as u64;
            Ok(progress(done))
        })?;
        let record = OfflineRecord { v: 1, file: node.id.clone(), rev: v.rev.clone(), content_key: b64(&v.content_key), manifest: v.manifest };
        let sealed = self.seal_local(&serde_json::to_vec(&record).expect("record serialises"), &offline_label(&node.id, &v.rev));
        Ok((v.rev, sealed))
    }

    /// Decrypts an offline copy made by `save_offline` into `out`, with no server involved.
    pub fn open_offline(&self, file: &str, rev: &str, record: &crate::vsp::Envelope, data: &mut dyn Read, out: &mut dyn Write) -> Result<u64, Error> {
        let r: OfflineRecord = serde_json::from_slice(&open(&self.drive_key, record, &offline_label(file, rev))?).map_err(|_| Error::Encoding)?;
        if r.file != file || r.rev != rev {
            return Err(Error::Damaged);
        }
        let ck: Key = crate::vsp::unb64(&r.content_key)?.try_into().map_err(|_| Error::Damaged)?;
        let mut written = 0u64;
        for (i, c) in r.manifest.chunks.iter().enumerate() {
            let mut blob = vec![0u8; c.size as usize];
            data.read_exact(&mut blob).map_err(|_| Error::Damaged)?;
            let plain = vsd::open_chunk(&ck, &r.manifest, &blob, file, rev, i)?;
            out.write_all(&plain).map_err(|e| Error::Io(e.to_string()))?;
            written += plain.len() as u64;
        }
        if written != r.manifest.size {
            return Err(Error::Damaged);
        }
        Ok(written)
    }

    /// Seals and opens small records with the drive key (the offline list of names, the sync engine's state).
    pub fn open_local(&self, env: &crate::vsp::Envelope, label: &str) -> Result<Vec<u8>, Error> {
        open(&self.drive_key, env, label)
    }

    /// Checks a version's signature (the current one unless `revision` names another), then hands each chunk (as
    /// stored, and decrypted) to `each`.
    fn verified_chunks(&self, node: &Node, revision: Option<&str>, each: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, Error>) -> Result<Verified, Error> {
        let item = self.open(node)?;
        let rev = match revision {
            Some(r) => r.to_string(),
            None => node.revision.as_ref().ok_or(Error::Damaged)?.id.clone(),
        };
        let r: Revision = self.api.drive("GET", &format!("/v1/revisions/{rev}"), None)?;
        if r.file_id != node.id {
            return Err(Error::Damaged);
        }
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
        for from in (0..n).step_by(16) {
            let indices: Vec<usize> = (from..(from + 16).min(n)).collect();
            let Urls { mut urls } = self.api.drive("POST", &format!("/v1/revisions/{}/urls", r.id), Some(json!({ "indices": indices })))?;
            urls.sort_by_key(|u| u.index);
            for u in urls {
                let blob = self.api.get_blob(&u.url, manifest.chunks[u.index].size)?;
                let plain = vsd::open_chunk(&ck, &manifest, &blob, &node.id, &r.id, u.index)?;
                if !each(&blob, &plain)? {
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(Verified { meta: item.meta, rev: r.id, content_key: ck, manifest })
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

/// A link as the owner sees it.
/// One saved version of a file.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub id: String,
    /// The encrypted size.
    pub size: u64,
    pub author: Option<String>,
    pub committed_at: Option<String>,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub key_epoch: u32,
}

#[derive(Clone, Debug)]
pub struct LinkInfo {
    pub id: String,
    pub node_id: String,
    pub url: String,
    pub password: bool,
    pub expires_at: Option<String>,
    pub max_downloads: Option<u64>,
    pub downloads: u64,
}

/// What photo backup may use while the app is locked: one folder's key (so it can add files there) and the signing
/// keys of the address that signs them. Nothing else in the drive, and nothing in Mail, opens with it; there's no
/// decryption key for mail (X-Wing) in it. The app keeps it in the phone's secure hardware while backup is on.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct BackupGrant {
    pub v: u8,
    pub folder: String,
    pub epoch: u32,
    #[serde(rename = "folderKey")]
    pub folder_key: String,
    pub author: String,
    pub ed25519: String,
    pub mldsa65: String,
}

/// Something shared with you.
#[derive(Clone, Debug)]
pub struct Incoming {
    pub id: String,
    pub node_id: String,
    pub from: String,
    pub role: String,
}

struct Verified {
    meta: Meta,
    rev: String,
    content_key: Key,
    manifest: vsd::Manifest,
}

/// What opens an offline copy: the version's content key and its chunk list, sealed with the drive key.
#[derive(serde::Serialize, serde::Deserialize)]
struct OfflineRecord {
    v: u8,
    file: String,
    rev: String,
    #[serde(rename = "contentKey")]
    content_key: String,
    manifest: vsd::Manifest,
}

fn offline_label(file: &str, rev: &str) -> String {
    format!("vsd:v1:offline:{file}:{rev}")
}

#[derive(Clone, Debug)]
pub struct ShareInfo {
    pub id: String,
    pub node_id: String,
    pub address: String,
    pub role: String,
}

impl Drive {
    /// What this account has shared, with people and by link (links with their URL, opened from the owner's copy).
    pub fn sharing(&self, origin: &str) -> Result<(Vec<ShareInfo>, Vec<LinkInfo>), Error> {
        let v: Value = self.api.drive("GET", "/v1/sharing", None)?;
        let root_key = self.key_of(&self.root_id()?)?;
        let shares = v["shares"].as_array().cloned().unwrap_or_default().iter().map(|s| ShareInfo {
            id: s["id"].as_str().unwrap_or_default().into(),
            node_id: s["nodeId"].as_str().unwrap_or_default().into(),
            address: s["address"].as_str().unwrap_or_default().into(),
            role: s["role"].as_str().unwrap_or("view").into(),
        }).collect();
        let mut links = Vec::new();
        for l in v["links"].as_array().cloned().unwrap_or_default() {
            let id = l["id"].as_str().unwrap_or_default().to_string();
            let Ok(record) = serde_json::from_value::<crate::vsp::Envelope>(l["ownerRecord"].clone()) else { continue };
            let Ok((secret, _)) = vsd::open_link_owner(&root_key, &record, &id) else { continue };
            links.push(LinkInfo {
                url: vsd::link_url(origin, &id, &secret),
                node_id: l["nodeId"].as_str().unwrap_or_default().into(),
                password: l["password"].as_bool().unwrap_or(false),
                expires_at: l["expiresAt"].as_str().map(String::from),
                max_downloads: l["maxDownloads"].as_u64(),
                downloads: l["downloads"].as_u64().unwrap_or(0),
                id,
            });
        }
        Ok((shares, links))
    }

    /// A public link: its secret goes only in the URL's #fragment. With a password, Argon2id (64 MiB) runs here.
    pub fn create_link(&self, origin: &str, id: &str, password: Option<&str>, expires_at: Option<&str>, max_downloads: Option<u64>) -> Result<String, Error> {
        let node_key = self.key_of(id)?;
        let epoch = self.node(id)?.key_epoch;
        let root_key = self.key_of(&self.root_id()?)?;
        let (link, secret): (String, Key) = (new_id(), random(&mut OsRng));
        let salt: Option<[u8; 16]> = password.map(|_| random(&mut OsRng));
        let pk = match (password, salt) {
            (Some(p), Some(s)) => Some(vsd::link_password_key(p, &s, vsd::LINK_KDF)?),
            _ => None,
        };
        let key = vsd::link_key(&secret, &link, pk.as_ref());
        let mut body = json!({
            "id": link, "nodeId": id, "keyEpoch": epoch,
            "nodeKey": vsd::seal_link_node_key(&mut OsRng, &key, &node_key, &link, id),
            "ownerRecord": vsd::seal_link_owner(&mut OsRng, &root_key, &secret, &key, &link),
        });
        if let Some(s) = salt { body["salt"] = json!(b64(&s)); }
        if let Some(e) = expires_at { body["expiresAt"] = json!(e); }
        if let Some(m) = max_downloads { body["maxDownloads"] = json!(m); }
        let _: Value = self.api.drive("POST", "/v1/links", Some(body))?;
        Ok(vsd::link_url(origin, &link, &secret))
    }

    pub fn remove_link(&self, link: &str) -> Result<(), Error> {
        let _: Value = self.api.drive("DELETE", &format!("/v1/links/{link}"), None)?;
        Ok(())
    }

    /// Shares with a VaultSpec address: its published key is checked against its own signature first.
    pub fn share_with(&self, id: &str, address: &str, role: &str) -> Result<ShareInfo, Error> {
        let address = address.trim().to_lowercase();
        if self.account.addresses.iter().any(|a| a.to_lowercase() == address) {
            return Err(Error::Setup("That’s one of your own addresses.".into()));
        }
        let (public, key_id) = self.published_key(&address, "Make a link instead.")?;
        let key = self.key_of(id)?;
        let epoch = self.node(id)?.key_epoch;
        let share = new_id();
        let _: Value = self.api.drive("POST", "/v1/shares", Some(json!({
            "id": share, "nodeId": id, "keyEpoch": epoch, "address": address, "from": self.account.email.to_lowercase(), "role": role,
            "wrapped": vsd::wrap_share_key(&mut OsRng, &public.xwing, &key, &share, &key_id)?,
        })))?;
        Ok(ShareInfo { id: share, node_id: id.into(), address, role: role.into() })
    }

    /// An address's published key and its id, checked against its own signature. `otherwise` says what to do
    /// when it has none.
    fn published_key(&self, address: &str, otherwise: &str) -> Result<(PublicKeys, String), Error> {
        let entry: DirectoryEntry = match self.api.mail("GET", &format!("/v1/directory?address={}", urlencode(address)), None) {
            Ok(e) => e,
            Err(Error::Http { status: 404, .. }) => return Err(Error::Setup(format!("{address} doesn’t have a VaultSpec address key yet. {otherwise}"))),
            Err(e) => return Err(e),
        };
        let public = PublicKeys::from_json(&entry.public_keys)?;
        if !public.verify(&address_key_message(address, &public), &entry.signature) {
            return Err(Error::Setup(format!("{address}’s published key isn’t signed properly, so it wasn’t used.")));
        }
        Ok((public, entry.id))
    }

    /// Changes what someone you shared with can do: "view" or "edit".
    pub fn set_role(&self, share: &str, role: &str) -> Result<(), Error> {
        let _: Value = self.api.drive("PATCH", &format!("/v1/shares/{share}"), Some(json!({ "role": role })))?;
        Ok(())
    }

    /// Changes a link's expiry and download limit (None for no limit). Its password can only be set when it's made.
    pub fn update_link(&self, link: &str, expires_at: Option<&str>, max_downloads: Option<u64>) -> Result<(), Error> {
        let _: Value = self.api.drive("PATCH", &format!("/v1/links/{link}"), Some(json!({ "expiresAt": expires_at, "maxDownloads": max_downloads })))?;
        Ok(())
    }

    /// Stops sharing with someone, then gives the item and everything inside new keys, so what's written from now on
    /// can't be opened with keys they kept. Returns how many items got new keys.
    pub fn unshare(&self, share: &str) -> Result<usize, Error> {
        let _: Value = self.api.drive("DELETE", &format!("/v1/shares/{share}"), None)?;
        self.finish_removals()
    }

    /// Gives new keys to whatever still needs them after someone was removed (perhaps on another device that stopped
    /// before it finished). Safe to call any time: with nothing waiting it only reads the tree. Returns how many
    /// items got new keys.
    pub fn finish_removals(&self) -> Result<usize, Error> {
        let mut rows = self.own_tree()?;
        let pending: Vec<String> = rows.values().filter(|r| r.rekey_needed).map(|r| r.id.clone()).collect();
        // The highest first: new keys for it cover everything below
        let tops: Vec<String> = pending.iter().filter(|r| !pending.iter().any(|o| o != *r && is_below(&rows, r, o))).cloned().collect();
        let mut done = 0;
        for top in tops {
            let mut attempt = 0;
            loop {
                match self.rekey(&top, &rows) {
                    Ok(n) => { done += n; break }
                    Err(Error::Http { status: 409, code, .. }) if code == "tree_changed" && attempt < 2 => {
                        attempt += 1;
                        rows = self.own_tree()?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(done)
    }

    /// Every item of this account that isn't purged, Trash included, as the server has it now.
    fn own_tree(&self) -> Result<HashMap<String, Node>, Error> {
        let mut rows = HashMap::new();
        let mut since = 0;
        loop {
            let page: Changes = self.api.drive("GET", &format!("/v1/changes?since={since}&limit=1000"), None)?;
            for n in page.nodes {
                if n.purged { rows.remove(&n.id); } else { self.remember(&n); rows.insert(n.id.clone(), n); }
            }
            since = page.cursor;
            if !page.more { break }
        }
        Ok(rows)
    }

    /// New keys for a node and everything below it, its shares and links re-wrapped, sent as one change.
    fn rekey(&self, top: &str, rows: &HashMap<String, Node>) -> Result<usize, Error> {
        let node = rows.get(top).ok_or(Error::Damaged)?;
        let parent = node.parent_id.clone().ok_or_else(|| Error::Setup("Your top folder keeps its key.".into()))?;
        let parent_key = self.key_of(&parent)?;
        let mut children: HashMap<&str, Vec<&Node>> = HashMap::new();
        for r in rows.values() {
            if let Some(p) = r.parent_id.as_deref() { children.entry(p).or_default().push(r) }
        }
        let mut fresh: HashMap<String, (u32, Key)> = HashMap::new();
        let mut nodes = Vec::new();
        let mut stack: Vec<(&Node, Key)> = vec![(node, parent_key)];
        while let Some((r, new_parent_key)) = stack.pop() {
            let old = self.key_of(&r.id).map_err(|_| Error::Setup("Part of it can’t be opened on this device, so it can’t get new keys.".into()))?;
            let key: Key = random(&mut OsRng);
            let meta = vsd::open_meta(&old, r.meta.as_ref().ok_or(Error::Damaged)?, &r.id)?;
            let p = r.parent_id.as_deref().ok_or(Error::Damaged)?;
            let mut n = json!({
                "id": r.id, "keyEpoch": r.key_epoch,
                "nodeKey": vsd::seal_node_key(&mut OsRng, &new_parent_key, &key, &r.id, p),
                "meta": vsd::seal_meta(&mut OsRng, &key, &meta, &r.id),
            });
            if r.kind == "file" {
                n["priorKey"] = serde_json::to_value(vsd::seal_prior_key(&mut OsRng, &key, &old, &r.id, r.key_epoch)).unwrap();
            }
            nodes.push(n);
            fresh.insert(r.id.clone(), (r.key_epoch + 1, key));
            for c in children.get(r.id.as_str()).into_iter().flatten() { stack.push((c, key)) }
        }
        let v: Value = self.api.drive("GET", "/v1/sharing", None)?;
        let mut shares = Vec::new();
        for s in v["shares"].as_array().cloned().unwrap_or_default() {
            let Some((_, key)) = s["nodeId"].as_str().and_then(|n| fresh.get(n)) else { continue };
            let (id, address) = (s["id"].as_str().unwrap_or_default(), s["address"].as_str().unwrap_or_default());
            let (public, key_id) = self.published_key(address, "Stop sharing with them first.")?;
            shares.push(json!({ "id": id, "wrapped": vsd::wrap_share_key(&mut OsRng, &public.xwing, key, id, &key_id)? }));
        }
        let root_key = self.key_of(&self.root_id()?)?;
        let mut links = Vec::new();
        for l in v["links"].as_array().cloned().unwrap_or_default() {
            let Some(node_id) = l["nodeId"].as_str() else { continue };
            let Some((_, key)) = fresh.get(node_id) else { continue };
            let id = l["id"].as_str().unwrap_or_default();
            let record: crate::vsp::Envelope = serde_json::from_value(l["ownerRecord"].clone()).map_err(|_| Error::Damaged)?;
            let (_, link_key) = vsd::open_link_owner(&root_key, &record, id)?;
            links.push(json!({ "id": id, "nodeKey": vsd::seal_link_node_key(&mut OsRng, &link_key, key, id, node_id) }));
        }
        let count = nodes.len();
        let _: Value = self.api.drive("POST", &format!("/v1/nodes/{top}/rekey"), Some(json!({ "nodes": nodes, "shares": shares, "links": links })))?;
        for (id, (epoch, key)) in fresh {
            self.forget(&id);
            self.keys.lock().unwrap().insert(id, (epoch, key));
        }
        Ok(count)
    }

    /// The narrow key set photo backup runs with (see [`BackupGrant`]).
    pub fn backup_grant(&self, folder: &str) -> Result<BackupGrant, Error> {
        let key = self.key_of(folder)?;
        let epoch = self.node(folder)?.key_epoch;
        let (author, keys) = self.signer()?;
        Ok(BackupGrant { v: 1, folder: folder.into(), epoch, folder_key: b64(&key), author, ed25519: b64(&keys.ed25519), mldsa65: b64(&keys.mldsa65) })
    }

    /// A drive that can only add files to the grant's folder. It holds no drive or Mail key (random ones stand in,
    /// which open nothing), and the walk up the tree stops at the folder: if the folder's keys change, uploads fail
    /// until the app makes a new grant.
    pub fn for_backup(api: Api, account_id: String, grant: &BackupGrant) -> Result<Self, Error> {
        if grant.v != 1 {
            return Err(Error::Version);
        }
        let k = |s: &str| -> Result<Key, Error> { crate::vsp::unb64(s)?.try_into().map_err(|_| Error::Damaged) };
        let account = Account { id: account_id, email: grant.author.clone(), addresses: vec![grant.author.clone()] };
        let d = Drive::new(api, account, random(&mut OsRng), random(&mut OsRng));
        let folder_key = k(&grant.folder_key)?;
        d.share_keys.lock().unwrap().insert(grant.folder.clone(), (grant.epoch, folder_key));
        d.keys.lock().unwrap().insert(grant.folder.clone(), (grant.epoch, folder_key));
        // Signing only: the X-Wing seed is random, so nothing sealed to the address opens with it
        let keys = PrivateKeys { xwing: random(&mut OsRng), ed25519: k(&grant.ed25519)?, mldsa65: k(&grant.mldsa65)? };
        d.address_keys.lock().unwrap().insert("backup".into(), AddressKey { address: grant.author.clone(), keys, active: true });
        Ok(d)
    }

    /// Shared with you: each share's key opened with your address key. Shares made for a key you no longer have, or
    /// that don't open, are left out.
    pub fn shared_with_me(&self) -> Result<Vec<(Incoming, Item)>, Error> {
        #[derive(serde::Deserialize)]
        struct Row {
            share: Value,
            node: Node,
        }
        #[derive(serde::Deserialize)]
        struct List {
            shared: Vec<Row>,
        }
        let List { shared } = self.api.drive("GET", "/v1/shared", None)?;
        let mut out = Vec::new();
        for Row { share, node } in shared {
            let Ok(wrapped) = serde_json::from_value::<vsd::WrappedShareKey>(share["wrapped"].clone()) else { continue };
            let share_id = share["id"].as_str().unwrap_or_default().to_string();
            let Some(xwing) = self.address_keys.lock().unwrap().get(&wrapped.key_id).map(|k| k.keys.xwing) else { continue };
            let Ok(key) = vsd::unwrap_share_key(&xwing, &wrapped, &share_id) else { continue };
            self.share_keys.lock().unwrap().insert(node.id.clone(), (node.key_epoch, key));
            self.keys.lock().unwrap().insert(node.id.clone(), (node.key_epoch, key));
            self.remember(&node);
            let Ok(item) = self.open(&node) else { continue };
            out.push((Incoming {
                id: share_id,
                node_id: node.id.clone(),
                from: share["from"].as_str().unwrap_or_default().into(),
                role: share["role"].as_str().unwrap_or("view").into(),
            }, item));
        }
        Ok(out)
    }

    /// Leaves something shared with you (the owner keeps it).
    pub fn leave_share(&self, share: &str) -> Result<(), Error> {
        let _: Value = self.api.drive("DELETE", &format!("/v1/shares/{share}"), None)?;
        Ok(())
    }

    /// A folder by name inside `parent`, made if there isn't one (photo backup's "Camera uploads").
    pub fn folder_named(&self, parent: &str, name: &str) -> Result<Item, Error> {
        if let Some(found) = self.children(parent)?.into_iter().find(|i| i.meta.kind == Kind::Folder && i.meta.name == name) {
            return Ok(found);
        }
        self.create_folder(parent, name)
    }
}

/// Whether `id` is somewhere inside `ancestor`.
fn is_below(rows: &HashMap<String, Node>, id: &str, ancestor: &str) -> bool {
    let mut at = rows.get(id).and_then(|r| r.parent_id.clone());
    while let Some(p) = at {
        if p == ancestor { return true }
        at = rows.get(&p).and_then(|r| r.parent_id.clone());
    }
    false
}

/// What `continue_upload` reads from: the file again, from any point.
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// An upload under way, as `begin` made it.
struct Pending {
    rev: String,
    file: String,
    key: Key,
    size: u64,
    count: usize,
    meta: Meta,
    /// A new version of an existing file (its metadata is sent at commit).
    version: bool,
}

/// What finishes an upload later: `Pending`, sealed with the drive key for the app to keep.
#[derive(serde::Serialize, serde::Deserialize)]
struct UploadRecord {
    v: u8,
    rev: String,
    file: String,
    key: String,
    size: u64,
    count: usize,
    meta: Meta,
    version: bool,
}

const UPLOAD_LABEL: &str = "vsd:v1:upload";

pub enum UploadTarget {
    NewFile { parent: String },
    NewVersion { file: String },
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
