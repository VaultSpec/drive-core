//! VaultSpec Drive format, version 1 (`spec/drive.md`): the Rust port of the web's `vsd.ts`, checked against
//! `spec/vsd-vectors.json`.
//!
//! drive key ─seals→ root folder key; folder key ─seals→ each child's node key; node key ─seals→ its metadata;
//! file key ─derives→ one content key per revision ─seals→ 4 MiB chunks, the manifest and the thumbnail.

use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::vsp::{self, b64, hkdf, key_from, open, open_key, random, seal, sha256, unb64, Envelope, Key, PrivateKeys, PublicKeys, Signature};
use crate::Error;

pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const CHUNK_FORMAT: u8 = 1;
/// 0x01, a 12-byte nonce and the 16-byte tag: the smallest chunk blob (an empty chunk).
pub const CHUNK_OVERHEAD: usize = 29;

pub mod aad {
    pub fn root_key(user: &str) -> String { format!("vsd:v1:root-key:{user}") }
    pub fn node_key(node: &str, parent: &str) -> String { format!("vsd:v1:node-key:{node}:{parent}") }
    pub fn meta(node: &str) -> String { format!("vsd:v1:meta:{node}") }
    pub fn content(file: &str, rev: &str) -> String { format!("vsd:v1:content:{file}:{rev}") }
    pub fn chunk(file: &str, rev: &str, index: usize, last: bool) -> String {
        format!("vsd:v1:chunk:{file}:{rev}:{index}:{}", u8::from(last))
    }
    pub fn manifest(file: &str, rev: &str) -> String { format!("vsd:v1:manifest:{file}:{rev}") }
    pub fn thumbnail(file: &str, rev: &str) -> String { format!("vsd:v1:thumbnail:{file}:{rev}") }
    pub fn share_key(share: &str, key: &str) -> String { format!("vsd:v1:share-key:{share}:{key}") }
    pub fn link(link: &str) -> String { format!("vsd:v1:link:{link}") }
    pub fn link_node_key(link: &str, node: &str) -> String { format!("vsd:v1:link-node-key:{link}:{node}") }
    pub fn prior_key(node: &str, epoch: u32) -> String { format!("vsd:v1:prior-key:{node}:{epoch}") }
    pub fn link_owner(link: &str) -> String { format!("vsd:v1:link-owner:{link}") }
    pub fn revision(file: &str, rev: &str) -> String { format!("vsd:v1:revision:{file}:{rev}:") }
}

// ─── The key tree ────────────────────────────────────────────────────────────

pub fn seal_root_key(rng: &mut (impl RngCore + CryptoRng), drive_key: &Key, root_key: &Key, user: &str) -> Envelope {
    seal(rng, drive_key, root_key, &aad::root_key(user))
}
pub fn open_root_key(drive_key: &Key, env: &Envelope, user: &str) -> Result<Key, Error> {
    open_key(drive_key, env, &aad::root_key(user))
}

/// A file's or folder's key, sealed with its parent folder's key. Moving re-seals only this.
pub fn seal_node_key(rng: &mut (impl RngCore + CryptoRng), parent_key: &Key, node_key: &Key, node: &str, parent: &str) -> Envelope {
    seal(rng, parent_key, node_key, &aad::node_key(node, parent))
}
pub fn open_node_key(parent_key: &Key, env: &Envelope, node: &str, parent: &str) -> Result<Key, Error> {
    open_key(parent_key, env, &aad::node_key(node, parent))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Folder,
    File,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub v: u8,
    pub name: String,
    pub kind: Kind,
    /// Media type, files only.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Size before encryption, files only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// When it last changed on the device it came from (ISO 8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
}

pub fn seal_meta(rng: &mut (impl RngCore + CryptoRng), node_key: &Key, meta: &Meta, node: &str) -> Envelope {
    seal(rng, node_key, &serde_json::to_vec(meta).expect("meta serialises"), &aad::meta(node))
}
pub fn open_meta(node_key: &Key, env: &Envelope, node: &str) -> Result<Meta, Error> {
    let m: Meta = serde_json::from_slice(&open(node_key, env, &aad::meta(node))?).map_err(|_| Error::Encoding)?;
    if m.v != 1 {
        return Err(Error::Version);
    }
    Ok(m)
}

// ─── File content ────────────────────────────────────────────────────────────

pub fn content_key(file_key: &Key, file: &str, rev: &str) -> Key {
    hkdf(file_key, &aad::content(file, rev))
}

/// `0x01 | nonce | AES-256-GCM(content key, chunk)`; its number and whether it's the last are bound in.
pub fn encrypt_chunk(rng: &mut (impl RngCore + CryptoRng), key: &Key, data: &[u8], file: &str, rev: &str, index: usize, last: bool) -> Result<Vec<u8>, Error> {
    if data.len() > CHUNK_SIZE {
        return Err(Error::TooBig);
    }
    let nonce: [u8; 12] = random(rng);
    let mut out = Vec::with_capacity(data.len() + CHUNK_OVERHEAD);
    out.push(CHUNK_FORMAT);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&vsp::gcm_encrypt(key, &nonce, data, &aad::chunk(file, rev, index, last)));
    Ok(out)
}

pub fn decrypt_chunk(key: &Key, blob: &[u8], file: &str, rev: &str, index: usize, last: bool) -> Result<Vec<u8>, Error> {
    if blob.len() < CHUNK_OVERHEAD || blob[0] != CHUNK_FORMAT {
        return Err(Error::Version);
    }
    vsp::gcm_decrypt(key, &blob[1..13], &blob[13..], &aad::chunk(file, rev, index, last))
}

pub fn chunk_hash(blob: &[u8]) -> String {
    b64(&sha256(blob))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub size: u64,
    pub hash: String,
}

/// What a revision is made of: sealed with its content key and signed by whoever wrote it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u8,
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
    pub author: String,
    pub created: String,
}

/// Returns the sealed manifest and the exact bytes that were sealed (what the revision signature covers).
pub fn seal_manifest(rng: &mut (impl RngCore + CryptoRng), key: &Key, m: &Manifest, file: &str, rev: &str) -> (Envelope, Vec<u8>) {
    let bytes = serde_json::to_vec(m).expect("manifest serialises");
    (seal(rng, key, &bytes, &aad::manifest(file, rev)), bytes)
}

pub fn open_manifest(key: &Key, env: &Envelope, file: &str, rev: &str) -> Result<(Manifest, Vec<u8>), Error> {
    let bytes = open(key, env, &aad::manifest(file, rev))?;
    let m: Manifest = serde_json::from_slice(&bytes).map_err(|_| Error::Encoding)?;
    if m.v != 1 {
        return Err(Error::Version);
    }
    Ok((m, bytes))
}

pub fn revision_message(file: &str, rev: &str, manifest_bytes: &[u8]) -> Vec<u8> {
    [aad::revision(file, rev).as_bytes(), &sha256(manifest_bytes)].concat()
}
pub fn sign_revision(keys: &PrivateKeys, file: &str, rev: &str, manifest_bytes: &[u8]) -> Signature {
    keys.sign(&revision_message(file, rev, manifest_bytes))
}
pub fn verify_revision(public: &PublicKeys, file: &str, rev: &str, manifest_bytes: &[u8], sig: &Signature) -> bool {
    public.verify(&revision_message(file, rev, manifest_bytes), sig)
}

/// The number of chunks a file of `size` bytes has (an empty file is one empty chunk).
pub fn chunk_count(size: u64) -> usize {
    (size.div_ceil(CHUNK_SIZE as u64) as usize).max(1)
}

pub struct EncryptedFile {
    pub blobs: Vec<Vec<u8>>,
    pub manifest: Manifest,
    pub sealed_manifest: Envelope,
    pub manifest_bytes: Vec<u8>,
}

/// A whole file in memory (tests and small files; the sync engine streams chunk by chunk with the same steps).
pub fn encrypt_file(rng: &mut (impl RngCore + CryptoRng), file_key: &Key, data: &[u8], file: &str, rev: &str, author: &str, created: &str) -> EncryptedFile {
    let key = content_key(file_key, file, rev);
    let count = chunk_count(data.len() as u64);
    let blobs: Vec<Vec<u8>> = (0..count)
        .map(|i| {
            let part = &data[(i * CHUNK_SIZE).min(data.len())..((i + 1) * CHUNK_SIZE).min(data.len())];
            encrypt_chunk(rng, &key, part, file, rev, i, i == count - 1).expect("chunk fits")
        })
        .collect();
    let manifest = Manifest {
        v: 1,
        size: data.len() as u64,
        chunks: blobs.iter().map(|b| ChunkRef { size: b.len() as u64, hash: chunk_hash(b) }).collect(),
        author: author.into(),
        created: created.into(),
    };
    let (sealed_manifest, manifest_bytes) = seal_manifest(rng, &key, &manifest, file, rev);
    EncryptedFile { blobs, manifest, sealed_manifest, manifest_bytes }
}

/// Checks a chunk against the manifest, then opens it.
pub fn open_chunk(key: &Key, manifest: &Manifest, blob: &[u8], file: &str, rev: &str, index: usize) -> Result<Vec<u8>, Error> {
    let want = manifest.chunks.get(index).ok_or(Error::Damaged)?;
    if blob.len() as u64 != want.size || chunk_hash(blob) != want.hash {
        return Err(Error::Damaged);
    }
    decrypt_chunk(key, blob, file, rev, index, index + 1 == manifest.chunks.len())
}

pub fn decrypt_file(file_key: &Key, sealed: &Envelope, blobs: &[Vec<u8>], file: &str, rev: &str) -> Result<Vec<u8>, Error> {
    let key = content_key(file_key, file, rev);
    let (manifest, _) = open_manifest(&key, sealed, file, rev)?;
    if blobs.len() != manifest.chunks.len() {
        return Err(Error::Damaged);
    }
    let mut out = Vec::with_capacity(manifest.size as usize);
    for (i, b) in blobs.iter().enumerate() {
        out.extend(open_chunk(&key, &manifest, b, file, rev, i)?);
    }
    if out.len() as u64 != manifest.size {
        return Err(Error::Damaged);
    }
    Ok(out)
}

pub fn seal_thumbnail(rng: &mut (impl RngCore + CryptoRng), file_key: &Key, image: &[u8], file: &str, rev: &str) -> Envelope {
    seal(rng, &content_key(file_key, file, rev), image, &aad::thumbnail(file, rev))
}
pub fn open_thumbnail(file_key: &Key, env: &Envelope, file: &str, rev: &str) -> Result<Vec<u8>, Error> {
    open(&content_key(file_key, file, rev), env, &aad::thumbnail(file, rev))
}

// ─── Sharing with a VaultSpec address ───────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedShareKey {
    pub v: u8,
    pub key_id: String,
    pub kem: String,
    pub n: String,
    pub c: String,
}

pub fn wrap_share_key(rng: &mut (impl RngCore + CryptoRng), xwing_public: &[u8], node_key: &Key, share: &str, key_id: &str) -> Result<WrappedShareKey, Error> {
    let (ss, ct) = vsp::xwing_encapsulate(rng, xwing_public)?;
    let label = aad::share_key(share, key_id);
    let env = seal(rng, &hkdf(&ss, &label), node_key, &label);
    Ok(WrappedShareKey { v: vsp::VERSION, key_id: key_id.into(), kem: b64(&ct), n: env.n, c: env.c })
}

pub fn unwrap_share_key(xwing_seed: &Key, w: &WrappedShareKey, share: &str) -> Result<Key, Error> {
    if w.v != vsp::VERSION {
        return Err(Error::Version);
    }
    let label = aad::share_key(share, &w.key_id);
    let ss = vsp::xwing_decapsulate(xwing_seed, &unb64(&w.kem)?)?;
    open_key(&hkdf(&ss, &label), &Envelope { v: w.v, n: w.n.clone(), c: w.c.clone() }, &label)
}

// ─── Public links ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkKdf {
    pub t: u32,
    pub m: u32,
    pub p: u32,
}
pub const LINK_KDF: LinkKdf = LinkKdf { t: 3, m: 65536, p: 1 };

pub fn link_password_key(password: &str, salt: &[u8], kdf: LinkKdf) -> Result<Key, Error> {
    let params = argon2::Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|_| Error::Encoding)?;
    let mut out = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.nfkc().collect::<String>().as_bytes(), salt, &mut out)
        .map_err(|_| Error::Encoding)?;
    Ok(out)
}

pub fn link_key(secret: &[u8], link: &str, password_key: Option<&Key>) -> Key {
    match password_key {
        Some(pk) => hkdf(&[secret, pk.as_slice()].concat(), &aad::link(link)),
        None => hkdf(secret, &aad::link(link)),
    }
}

pub fn seal_link_node_key(rng: &mut (impl RngCore + CryptoRng), key: &Key, node_key: &Key, link: &str, node: &str) -> Envelope {
    seal(rng, key, node_key, &aad::link_node_key(link, node))
}
pub fn open_link_node_key(key: &Key, env: &Envelope, link: &str, node: &str) -> Result<Key, Error> {
    open_key(key, env, &aad::link_node_key(link, node))
}

pub fn link_url(origin: &str, link: &str, secret: &[u8]) -> String {
    format!("{origin}/s/{link}#{}", b64(secret))
}

pub fn parse_link_url(text: &str) -> Result<(String, Key), Error> {
    let u = url::Url::parse(text).map_err(|_| Error::Encoding)?;
    let id = u.path().strip_prefix("/s/").ok_or(Error::Encoding)?;
    if id.len() != 36 || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(Error::Encoding);
    }
    Ok((id.into(), key_from(&unb64(u.fragment().unwrap_or(""))?).map_err(|_| Error::Encoding)?))
}

/// For the owner: the link's secret and key, sealed with the root folder key, so the link can be copied again.
pub fn seal_link_owner(rng: &mut (impl RngCore + CryptoRng), root_key: &Key, secret: &Key, key: &Key, link: &str) -> Envelope {
    seal(rng, root_key, &[secret.as_slice(), key].concat(), &aad::link_owner(link))
}
pub fn open_link_owner(root_key: &Key, env: &Envelope, link: &str) -> Result<(Key, Key), Error> {
    let b = open(root_key, env, &aad::link_owner(link))?;
    if b.len() != 64 {
        return Err(Error::Damaged);
    }
    Ok((key_from(&b[..32])?, key_from(&b[32..])?))
}

// ─── New keys after removing someone ─────────────────────────────────────────

pub fn seal_prior_key(rng: &mut (impl RngCore + CryptoRng), new_key: &Key, old_key: &Key, node: &str, epoch: u32) -> Envelope {
    seal(rng, new_key, old_key, &aad::prior_key(node, epoch))
}

/// The file key a version was written with: walk back from the current key through the sealed earlier ones.
pub fn key_for_epoch(current: &Key, current_epoch: u32, want: u32, node: &str, prior: impl Fn(u32) -> Option<Envelope>) -> Result<Key, Error> {
    let mut key = *current;
    for e in (want..current_epoch).rev() {
        key = open_key(&key, &prior(e).ok_or(Error::Damaged)?, &aad::prior_key(node, e))?;
    }
    Ok(key)
}
