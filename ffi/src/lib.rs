//! VaultSpec Drive for the phone apps, through UniFFI. Every call blocks (the apps call it off the main thread) and
//! does its own HTTP; sign-in stays with the vaultspec-account library, which hands over the session through
//! [`Tokens`] and the account's drive and Mail keys. Files cross as paths (a content URI's `/proc/self/fd/N` works),
//! so big files never pass through the app's memory.

use std::fs::File;
use std::sync::Arc;

use vaultspec_drive_core as core;
use vaultspec_drive_core::api::{Api, Node};
use vaultspec_drive_core::drive::{Account, Drive, Item, UploadTarget};
use vaultspec_drive_core::vsd::{Kind, Meta};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DriveError {
    /// The server refused it; `text` is ready to show.
    #[error("{text}")]
    Server { status: i32, code: String, text: String },
    /// No connection to VaultSpec.
    #[error("{reason}")]
    Offline { reason: String },
    /// The session can't be renewed: sign in again.
    #[error("signed out")]
    SignedOut,
    #[error("cancelled")]
    Cancelled,
    /// Something here didn't open or check out (a changed file, a missing signature, a file that can't be read).
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<core::Error> for DriveError {
    fn from(e: core::Error) -> Self {
        match e {
            core::Error::Http { status: 401, .. } => DriveError::SignedOut,
            core::Error::Http { status, code, message } => DriveError::Server { status: status.into(), code, text: message },
            core::Error::Network(reason) => DriveError::Offline { reason },
            core::Error::Cancelled => DriveError::Cancelled,
            other => DriveError::Failed { reason: other.to_string() },
        }
    }
}

/// The app's session: the current access token, renewed through the account library when it expires.
#[uniffi::export(with_foreign)]
pub trait Tokens: Send + Sync {
    fn access_token(&self) -> String;
    /// Renew once; an error means the session ended (sign in again).
    fn renew(&self) -> Result<String, DriveError>;
}

struct TokenBridge(Arc<dyn Tokens>);
impl core::api::Session for TokenBridge {
    fn access_token(&self) -> String {
        self.0.access_token()
    }
    fn renew(&self) -> Result<String, core::Error> {
        self.0.renew().map_err(|_| core::Error::Http { status: 401, code: "signed_out".into(), message: "Sign in again.".into() })
    }
}

/// Progress for one transfer; returning false stops it.
#[uniffi::export(with_foreign)]
pub trait Transfer: Send + Sync {
    fn progress(&self, done: i64, total: i64) -> bool;
}

/// A file or folder with its name opened.
#[derive(uniffi::Record, Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub parent_id: Option<String>,
    pub folder: bool,
    pub name: String,
    pub media_type: Option<String>,
    /// Size before encryption.
    pub size: i64,
    /// When it last changed on the device it came from (ms since 1970), if known.
    pub modified_ms: Option<i64>,
    /// When the server last changed it (ms since 1970).
    pub updated_ms: Option<i64>,
    pub revision_id: Option<String>,
    pub has_thumbnail: bool,
    pub in_trash: bool,
    /// The node exactly as the server sent it (sealed); give it back to open the same entry offline.
    pub node_json: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct Storage {
    pub used: i64,
    pub limit: i64,
    pub max_file: Option<i64>,
    pub plan: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct Link {
    pub id: String,
    pub node_id: String,
    pub url: String,
    pub password: bool,
    pub expires_at: Option<String>,
    pub max_downloads: Option<i64>,
    pub downloads: i64,
}

/// Something shared with you, with what you may do (`view` or `edit`).
#[derive(uniffi::Record, Clone, Debug)]
pub struct SharedEntry {
    pub share_id: String,
    pub from: String,
    pub role: String,
    pub entry: Entry,
}

/// An offline copy: the version kept, and the sealed record that opens it (store it with the copy).
#[derive(uniffi::Record, Clone, Debug)]
pub struct OfflineCopy {
    pub revision_id: String,
    pub record: String,
}

/// One saved version of a file, newest first.
#[derive(uniffi::Record, Clone, Debug)]
pub struct FileVersion {
    pub id: String,
    /// The encrypted size (each version's own size is sealed inside it).
    pub size: i64,
    pub author: Option<String>,
    pub committed_at: Option<String>,
    pub current: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct Share {
    pub id: String,
    pub node_id: String,
    pub address: String,
    pub role: String,
}

fn ms(iso: &Option<String>) -> Option<i64> {
    iso.as_deref().and_then(parse_iso_ms)
}

/// `2026-12-23T10:00:00.000Z` or with an offset the server adds (`+00:00`): milliseconds since 1970.
fn parse_iso_ms(s: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let frac = if s.as_bytes().get(19) == Some(&b'.') { n(20..23).unwrap_or(0) } else { 0 };
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some((days * 86_400 + h * 3600 + mi * 60 + se) * 1000 + frac)
}

fn entry(i: Item) -> Entry {
    Entry {
        id: i.node.id.clone(),
        parent_id: i.node.parent_id.clone(),
        folder: i.meta.kind == Kind::Folder,
        name: i.meta.name.clone(),
        media_type: i.meta.media_type.clone(),
        size: i.meta.size.unwrap_or(0) as i64,
        modified_ms: ms(&i.meta.modified),
        updated_ms: ms(&i.node.updated_at),
        revision_id: i.node.revision.as_ref().map(|r| r.id.clone()),
        has_thumbnail: i.node.revision.as_ref().is_some_and(|r| r.thumbnail),
        in_trash: i.node.trashed_at.is_some(),
        node_json: serde_json_string(&i.node),
    }
}

fn serde_json_string(n: &Node) -> String {
    // The core already depends on serde_json; reach it through the node's own serialisation
    core::api::node_to_json(n)
}

#[derive(uniffi::Object)]
pub struct DriveClient {
    drive: Drive,
    /// The web address links are made for (https://drive.vaultspec.me).
    web_url: String,
}

#[uniffi::export]
impl DriveClient {
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new(drive_url: String, mail_url: String, web_url: String, account_id: String, addresses: Vec<String>, drive_key: Vec<u8>, mail_key: Vec<u8>, tokens: Arc<dyn Tokens>) -> Result<Arc<Self>, DriveError> {
        let key = |b: &[u8]| core::vsp::key_from(b).map_err(|_| DriveError::Failed { reason: "a key must be 32 bytes".into() });
        let email = addresses.first().cloned().ok_or(DriveError::Failed { reason: "the account has no address".into() })?;
        let api = Api::new(&drive_url, &mail_url, Arc::new(TokenBridge(tokens)));
        let drive = Drive::new(api, Account { id: account_id, email, addresses }, key(&drive_key)?, key(&mail_key)?);
        Ok(Arc::new(DriveClient { drive, web_url: web_url.trim_end_matches('/').into() }))
    }

    /// Opens the drive (setting it up the first time) and the address keys. Returns the top folder.
    pub fn start(&self) -> Result<Entry, DriveError> {
        let (root, _) = self.drive.start()?;
        Ok(entry(self.drive.open(&root)?))
    }

    pub fn children(&self, folder_id: String) -> Result<Vec<Entry>, DriveError> {
        Ok(self.drive.children(&folder_id)?.into_iter().map(entry).collect())
    }

    /// Opens a node kept from an earlier listing (offline): only the keys above it are needed, from memory.
    pub fn reopen(&self, node_json: String) -> Result<Entry, DriveError> {
        let node = core::api::node_from_json(&node_json)?;
        Ok(entry(self.drive.open(&node)?))
    }

    pub fn trash_list(&self) -> Result<Vec<Entry>, DriveError> {
        Ok(self.drive.trash_list()?.into_iter().map(entry).collect())
    }

    pub fn storage(&self) -> Result<Storage, DriveError> {
        Ok(storage(self.drive.usage()?))
    }

    pub fn create_folder(&self, parent_id: String, name: String) -> Result<Entry, DriveError> {
        Ok(entry(self.drive.create_folder(&parent_id, &name)?))
    }

    /// The folder with this name inside the parent, made if it isn't there.
    pub fn folder_named(&self, parent_id: String, name: String) -> Result<Entry, DriveError> {
        Ok(entry(self.drive.folder_named(&parent_id, &name)?))
    }

    pub fn rename(&self, id: String, name: String) -> Result<Entry, DriveError> {
        let node = self.drive.rename(&id, &name)?;
        Ok(entry(self.drive.open(&node)?))
    }

    pub fn move_to(&self, id: String, parent_id: String) -> Result<Entry, DriveError> {
        let node = self.drive.move_to(&id, &parent_id)?;
        Ok(entry(self.drive.open(&node)?))
    }

    pub fn trash(&self, id: String) -> Result<(), DriveError> {
        self.drive.trash(&id)?;
        Ok(())
    }

    pub fn restore(&self, id: String) -> Result<(), DriveError> {
        self.drive.restore(&id)?;
        Ok(())
    }

    /// Deletes something in Trash for good, with everything inside; returns the storage used now.
    pub fn erase(&self, id: String) -> Result<Storage, DriveError> {
        Ok(storage(self.drive.erase(&id)?))
    }

    /// Deletes everything in Trash for good; returns the storage used now.
    pub fn empty_trash(&self) -> Result<Storage, DriveError> {
        Ok(storage(self.drive.empty_trash()?))
    }

    /// Uploads the file at `path` (encrypted here, 4 MiB at a time) into `parent_id`, or as a new version of
    /// `existing_id`. `thumbnail` is a small JPEG the app made, sealed like the file.
    #[allow(clippy::too_many_arguments)]
    pub fn upload(&self, path: String, name: String, media_type: String, modified_ms: Option<i64>, parent_id: Option<String>, existing_id: Option<String>, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        let f = File::open(&path).map_err(|e| DriveError::Failed { reason: e.to_string() })?;
        self.upload_file(f, name, media_type, modified_ms, parent_id, existing_id, thumbnail, transfer)
    }

    /// The same as `upload`, from a file descriptor already open for reading (Android hands these out for picked and
    /// shared files, which can't be opened again by path). The descriptor is duplicated: the caller still owns and
    /// closes its own.
    #[cfg(unix)]
    pub fn upload_fd(&self, fd: i32, name: String, media_type: String, modified_ms: Option<i64>, parent_id: Option<String>, existing_id: Option<String>, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        use std::os::fd::BorrowedFd;
        if fd < 0 { return Err(DriveError::Failed { reason: "no file to read".into() }) }
        // SAFETY: the caller keeps `fd` open for this call; we only clone it into a descriptor we own.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map_err(|e| DriveError::Failed { reason: e.to_string() })?;
        self.upload_file(File::from(owned), name, media_type, modified_ms, parent_id, existing_id, thumbnail, transfer)
    }

    /// Starts an upload that can pick up where it stopped, even after the app restarts. Returns its record (sealed
    /// with the drive key): keep it with the queued upload, and pass it to `continue_upload` until that succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn start_upload(&self, name: String, media_type: String, size: i64, modified_ms: Option<i64>, parent_id: Option<String>, existing_id: Option<String>) -> Result<String, DriveError> {
        let size = u64::try_from(size).map_err(|_| DriveError::Failed { reason: "bad size".into() })?;
        let meta = Meta { v: 1, name, kind: Kind::File, media_type: Some(media_type), size: Some(size), modified: modified_ms.map(core::drive::iso_from_unix_millis) };
        let record = self.drive.start_upload(target_of(parent_id, existing_id)?, meta, size)?;
        Ok(serde_json::to_string(&record).expect("an envelope serialises"))
    }

    /// Sends what's missing of the upload in `record` from the file at `path` (the same bytes as when it started),
    /// then finishes it. If it fails, call it again later; `cancel_upload` drops it.
    pub fn continue_upload(&self, record: String, path: String, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        let f = File::open(&path).map_err(|e| DriveError::Failed { reason: e.to_string() })?;
        self.continue_from(record, f, thumbnail, transfer)
    }

    /// The same as `continue_upload`, from a file descriptor open for reading (duplicated; the caller closes its own).
    #[cfg(unix)]
    pub fn continue_upload_fd(&self, record: String, fd: i32, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        use std::os::fd::BorrowedFd;
        if fd < 0 { return Err(DriveError::Failed { reason: "no file to read".into() }) }
        // SAFETY: the caller keeps `fd` open for this call; we only clone it into a descriptor we own.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map_err(|e| DriveError::Failed { reason: e.to_string() })?;
        self.continue_from(record, File::from(owned), thumbnail, transfer)
    }

    /// Drops an upload that won't be finished.
    pub fn cancel_upload(&self, record: String) -> Result<(), DriveError> {
        Ok(self.drive.cancel_upload(&envelope_of(&record)?)?)
    }

    /// Downloads the current version into `path`, checking its signature and every chunk; a half-written file is
    /// removed.
    pub fn download(&self, id: String, path: String, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        let node = self.drive.node_fresh(&id)?;
        let item = self.drive.open(&node)?;
        let total = item.meta.size.unwrap_or(0);
        let result = (|| {
            let mut f = File::create(&path).map_err(|e| core::Error::Io(e.to_string()))?;
            self.drive.download(&node, &mut f, &mut |done| transfer.progress(done as i64, total as i64))?;
            f.sync_all().map_err(|e| core::Error::Io(e.to_string()))
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&path);
            return Err(e.into());
        }
        Ok(entry(item))
    }

    /// The file's saved versions, newest first.
    pub fn versions(&self, id: String) -> Result<Vec<FileVersion>, DriveError> {
        Ok(self.drive.versions(&id)?.into_iter().map(|v| FileVersion { id: v.id, size: v.size as i64, author: v.author, committed_at: v.committed_at, current: v.current }).collect())
    }

    /// Decrypts one version into `path`, checked like a download (signature, every chunk). Returns its size.
    pub fn download_version(&self, id: String, revision_id: String, path: String, transfer: Arc<dyn Transfer>) -> Result<i64, DriveError> {
        let node = self.drive.node_fresh(&id)?;
        let result = (|| {
            let mut f = File::create(&path).map_err(|e| core::Error::Io(e.to_string()))?;
            let n = self.drive.download_version(&node, &revision_id, &mut f, &mut |done| transfer.progress(done as i64, -1))?;
            f.sync_all().map_err(|e| core::Error::Io(e.to_string()))?;
            Ok::<u64, core::Error>(n)
        })();
        match result {
            Ok(n) => Ok(n as i64),
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(e.into())
            }
        }
    }

    /// Makes an older version current again.
    pub fn restore_version(&self, id: String, revision_id: String) -> Result<Entry, DriveError> {
        let node = self.drive.restore_version(&id, &revision_id)?;
        Ok(entry(self.drive.open(&node)?))
    }

    /// Deletes a version that isn't current (owner only).
    pub fn delete_version(&self, revision_id: String) -> Result<(), DriveError> {
        Ok(self.drive.delete_version(&revision_id)?)
    }

    pub fn thumbnail(&self, id: String) -> Result<Option<Vec<u8>>, DriveError> {
        let node = self.drive.node_fresh(&id)?;
        Ok(self.drive.thumbnail(&node)?)
    }

    pub fn links(&self) -> Result<Vec<Link>, DriveError> {
        let (_, links) = self.drive.sharing(&self.web_url)?;
        Ok(links.into_iter().map(|l| Link { id: l.id, node_id: l.node_id, url: l.url, password: l.password, expires_at: l.expires_at, max_downloads: l.max_downloads.map(|m| m as i64), downloads: l.downloads as i64 }).collect())
    }

    pub fn shares(&self) -> Result<Vec<Share>, DriveError> {
        let (shares, _) = self.drive.sharing(&self.web_url)?;
        Ok(shares.into_iter().map(|s| Share { id: s.id, node_id: s.node_id, address: s.address, role: s.role }).collect())
    }

    /// A public link; the URL holds the secret after #, which never reaches the server.
    pub fn create_link(&self, id: String, password: Option<String>, expires_at: Option<String>, max_downloads: Option<i64>) -> Result<String, DriveError> {
        Ok(self.drive.create_link(&self.web_url, &id, password.as_deref().filter(|p| !p.is_empty()), expires_at.as_deref(), max_downloads.map(|m| m.max(1) as u64))?)
    }

    pub fn remove_link(&self, link_id: String) -> Result<(), DriveError> {
        Ok(self.drive.remove_link(&link_id)?)
    }

    /// A link's expiry and download limit; None for none. Both are set, so pass the one you aren't changing too.
    pub fn update_link(&self, link_id: String, expires_at: Option<String>, max_downloads: Option<i64>) -> Result<(), DriveError> {
        Ok(self.drive.update_link(&link_id, expires_at.as_deref(), max_downloads.map(|m| m.max(1) as u64))?)
    }

    /// What someone you shared with can do: `view` or `edit`.
    pub fn set_role(&self, share_id: String, role: String) -> Result<(), DriveError> {
        Ok(self.drive.set_role(&share_id, &role)?)
    }

    /// Stops sharing with someone, then gives the item and everything inside new keys. Returns how many items got
    /// new keys. If it stops partway, `finish_removals` (run at start) completes it.
    pub fn unshare(&self, share_id: String) -> Result<i64, DriveError> {
        Ok(self.drive.unshare(&share_id)? as i64)
    }

    /// Completes new keys left waiting after someone was removed, here or on another device. Cheap when nothing is
    /// waiting; call it after `start`.
    pub fn finish_removals(&self) -> Result<i64, DriveError> {
        Ok(self.drive.finish_removals()? as i64)
    }

    /// Shares with a VaultSpec address (`view` or `edit`).
    pub fn share_with(&self, id: String, address: String, role: String) -> Result<Share, DriveError> {
        let s = self.drive.share_with(&id, &address, &role)?;
        Ok(Share { id: s.id, node_id: s.node_id, address: s.address, role: s.role })
    }

    /// One item as the server has it now.
    pub fn entry(&self, id: String) -> Result<Entry, DriveError> {
        let node = self.drive.node_fresh(&id)?;
        Ok(entry(self.drive.open(&node)?))
    }

    /// The narrow keys photo backup runs with while the app is locked (JSON; secret: keep it in secure storage).
    pub fn backup_grant(&self, folder_id: String) -> Result<String, DriveError> {
        Ok(serde_json::to_string(&self.drive.backup_grant(&folder_id)?).expect("grant serialises"))
    }

    /// Shared with you, newest first; their folders open with `children` like your own.
    pub fn shared_with_me(&self) -> Result<Vec<SharedEntry>, DriveError> {
        Ok(self.drive.shared_with_me()?.into_iter().map(|(s, item)| SharedEntry { share_id: s.id, from: s.from, role: s.role, entry: entry(item) }).collect())
    }

    pub fn leave_share(&self, share_id: String) -> Result<(), DriveError> {
        Ok(self.drive.leave_share(&share_id)?)
    }

    /// Keeps the current version at `data_path`, still encrypted (checked like a download first). A failed copy is
    /// removed.
    pub fn save_offline(&self, id: String, data_path: String, transfer: Arc<dyn Transfer>) -> Result<OfflineCopy, DriveError> {
        let node = self.drive.node_fresh(&id)?;
        let total = node.revision.as_ref().map(|r| r.size).unwrap_or(0);
        let result = (|| {
            let mut f = std::io::BufWriter::new(File::create(&data_path).map_err(|e| core::Error::Io(e.to_string()))?);
            let (rev, record) = self.drive.save_offline(&node, &mut f, &mut |done| transfer.progress(done as i64, total as i64))?;
            let f = f.into_inner().map_err(|e| core::Error::Io(e.to_string()))?;
            f.sync_all().map_err(|e| core::Error::Io(e.to_string()))?;
            Ok::<_, core::Error>(OfflineCopy { revision_id: rev, record: serde_json::to_string(&record).expect("envelope serialises") })
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&data_path);
        }
        Ok(result?)
    }

    /// Decrypts an offline copy into `out_path`, without the server.
    pub fn open_offline(&self, id: String, revision_id: String, record: String, data_path: String, out_path: String) -> Result<(), DriveError> {
        let record = serde_json::from_str(&record).map_err(|_| DriveError::Failed { reason: "The offline copy is damaged.".into() })?;
        let result = (|| {
            let mut data = std::io::BufReader::new(File::open(&data_path).map_err(|e| core::Error::Io(e.to_string()))?);
            let mut out = File::create(&out_path).map_err(|e| core::Error::Io(e.to_string()))?;
            self.drive.open_offline(&id, &revision_id, &record, &mut data, &mut out)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&out_path);
        }
        result.map(|_| ()).map_err(Into::into)
    }

    /// Seals a small record for this device with the drive key (`name` keeps records apart).
    pub fn seal_record(&self, name: String, data: Vec<u8>) -> String {
        serde_json::to_string(&self.drive.seal_local(&data, &format!("vsd:v1:device:{name}"))).expect("envelope serialises")
    }

    pub fn open_record(&self, name: String, sealed: String) -> Result<Vec<u8>, DriveError> {
        let env = serde_json::from_str(&sealed).map_err(|_| DriveError::Failed { reason: "damaged record".into() })?;
        Ok(self.drive.open_local(&env, &format!("vsd:v1:device:{name}"))?)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn times() {
        assert_eq!(super::parse_iso_ms("2026-12-20T09:30:00.000Z"), Some(1_797_759_000_000));
        assert_eq!(super::parse_iso_ms("2026-12-20T09:30:00+00:00"), Some(1_797_759_000_000));
    }
}

impl DriveClient {
    #[allow(clippy::too_many_arguments)]
    fn continue_from(&self, record: String, mut f: File, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        let size = f.metadata().map_err(|e| DriveError::Failed { reason: e.to_string() })?.len();
        let node = self.drive.continue_upload(&envelope_of(&record)?, &mut f, thumbnail.as_deref(), &mut |done| transfer.progress(done as i64, size as i64))?;
        Ok(entry(self.drive.open(&node)?))
    }

    fn upload_file(&self, f: File, name: String, media_type: String, modified_ms: Option<i64>, parent_id: Option<String>, existing_id: Option<String>, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        upload_into(&self.drive, f, name, media_type, modified_ms, parent_id, existing_id, thumbnail, transfer)
    }
}

#[allow(clippy::too_many_arguments)]
fn upload_into(drive: &Drive, mut f: File, name: String, media_type: String, modified_ms: Option<i64>, parent_id: Option<String>, existing_id: Option<String>, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
    let size = f.metadata().map_err(|e| DriveError::Failed { reason: e.to_string() })?.len();
    let meta = Meta {
        v: 1,
        name,
        kind: Kind::File,
        media_type: Some(media_type),
        size: Some(size),
        modified: modified_ms.map(core::drive::iso_from_unix_millis),
    };
    let node = drive.upload(target_of(parent_id, existing_id)?, meta, size, &mut f, thumbnail.as_deref(), &mut |done| transfer.progress(done as i64, size as i64))?;
    Ok(entry(drive.open(&node)?))
}

/// Photo backup while the app is locked: adds files to one folder with the narrow keys of a backup grant (made by
/// `DriveClient::backup_grant` while unlocked). It can't read the rest of the drive or any mail.
#[derive(uniffi::Object)]
pub struct BackupClient {
    drive: Drive,
    folder: String,
}

#[uniffi::export]
impl BackupClient {
    #[uniffi::constructor]
    pub fn new(drive_url: String, mail_url: String, account_id: String, grant: String, tokens: Arc<dyn Tokens>) -> Result<Arc<Self>, DriveError> {
        let grant: core::drive::BackupGrant = serde_json::from_str(&grant).map_err(|_| DriveError::Failed { reason: "The backup keys are damaged. Open Drive to set them up again.".into() })?;
        let api = Api::new(&drive_url, &mail_url, Arc::new(TokenBridge(tokens)));
        Ok(Arc::new(BackupClient { folder: grant.folder.clone(), drive: Drive::for_backup(api, account_id, &grant)? }))
    }

    pub fn folder_id(&self) -> String {
        self.folder.clone()
    }

    /// Uploads an open file into the backup folder (the descriptor is duplicated; the caller closes its own).
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub fn upload_fd(&self, fd: i32, name: String, media_type: String, modified_ms: Option<i64>, thumbnail: Option<Vec<u8>>, transfer: Arc<dyn Transfer>) -> Result<Entry, DriveError> {
        use std::os::fd::BorrowedFd;
        if fd < 0 { return Err(DriveError::Failed { reason: "no file to read".into() }) }
        // SAFETY: the caller keeps `fd` open for this call; we only clone it into a descriptor we own.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().map_err(|e| DriveError::Failed { reason: e.to_string() })?;
        upload_into(&self.drive, File::from(owned), name, media_type, modified_ms, Some(self.folder.clone()), None, thumbnail, transfer)
    }
}

fn storage(u: core::api::Usage) -> Storage {
    Storage { used: u.used as i64, limit: u.limit as i64, max_file: u.max_file.map(|m| m as i64), plan: u.plan }
}

fn target_of(parent_id: Option<String>, existing_id: Option<String>) -> Result<UploadTarget, DriveError> {
    match (existing_id, parent_id) {
        (Some(file), _) => Ok(UploadTarget::NewVersion { file }),
        (None, Some(parent)) => Ok(UploadTarget::NewFile { parent }),
        (None, None) => Err(DriveError::Failed { reason: "upload needs a folder or a file".into() }),
    }
}

fn envelope_of(record: &str) -> Result<core::vsp::Envelope, DriveError> {
    serde_json::from_str(record).map_err(|_| DriveError::Failed { reason: "That upload's record is damaged. Start it again.".into() })
}
