//! The desktop sync engine: keeps a folder on disk and a folder in Drive the same.
//!
//! Each pass compares three views of every path: what was last synced (the *base*, kept in a small SQLite file),
//! what is on disk now, and what Drive has now (kept up to date from `/v1/changes`). A side that differs from the
//! base changed; the change is copied to the other side. When both sides changed the same file, Drive's version
//! takes the name and the version on disk is kept next to it as a conflict copy, which is uploaded too, so nothing
//! is lost. Moves on either side are recognised (the same node at a new path in Drive; the same size and time at a
//! new path on disk), so renaming a folder of photos moves it rather than sending it all again.
//!
//! Deletions are cautious: something is removed on one side only if the other side still has exactly what was last
//! synced. What Drive removes goes to Drive's Trash first, so it can be restored for 30 days.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use unicode_normalization::UnicodeNormalization;

use crate::api::Node;
use crate::drive::{iso_from_unix_millis, Drive, UploadTarget};
use crate::vsd::{Kind, Meta};
use crate::Error;

const TEMP_PREFIX: &str = ".vaultspec-";

/// Files that are never synced: system clutter and partial writes.
pub fn ignored(name: &str) -> bool {
    let lower = name.to_lowercase();
    name.starts_with(TEMP_PREFIX)
        || name.starts_with("._")
        || name.starts_with("~$")
        || matches!(lower.as_str(), ".ds_store" | "thumbs.db" | "desktop.ini" | ".localized" | "icon\r")
        || lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower.ends_with(".crdownload")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum K {
    File,
    Folder,
}

#[derive(Clone, Debug)]
struct Local {
    kind: K,
    size: u64,
    mtime: i64,
    disk: PathBuf,
}

#[derive(Clone, Debug)]
struct Remote {
    id: String,
    kind: K,
    rev: Option<String>,
    size: u64,
    modified: Option<String>,
    node: Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Base {
    node: String,
    kind: K,
    rev: Option<String>,
    size: u64,
    mtime: i64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub uploaded: Vec<String>,
    pub downloaded: Vec<String>,
    pub moved: Vec<String>,
    pub removed_here: Vec<String>,
    pub trashed_in_drive: Vec<String>,
    pub conflicts: Vec<String>,
    pub errors: Vec<String>,
}

impl Report {
    pub fn changed(&self) -> bool {
        !(self.uploaded.is_empty() && self.downloaded.is_empty() && self.moved.is_empty() && self.removed_here.is_empty() && self.trashed_in_drive.is_empty() && self.conflicts.is_empty())
    }
}

/// What the app shows while a pass runs.
pub trait Progress {
    fn file(&mut self, _path: &str, _done: u64, _total: u64) {}
}
impl Progress for () {}

pub struct Sync {
    drive: Arc<Drive>,
    local_root: PathBuf,
    remote_root: String,
    db: Connection,
    device: String,
}

fn mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn parse_iso_ms(s: &str) -> Option<i64> {
    // 2026-12-23T10:00:00.000Z (what every VaultSpec app writes)
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let ms = if b.get(19) == Some(&b'.') { n(20..23).unwrap_or(0) } else { 0 };
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + h * 3600 + mi * 60 + se) * 1000) + ms)
}

fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(p, _)| p).unwrap_or("")
}

fn name_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(_, n)| n).unwrap_or(path)
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() { name.to_string() } else { format!("{parent}/{name}") }
}

fn under(path: &str, folder: &str) -> bool {
    path.len() > folder.len() && path.starts_with(folder) && path.as_bytes()[folder.len()] == b'/'
}

fn media_type(name: &str) -> String {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "zip" => "application/zip",
        "mp3" => "audio/mpeg",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
    .into()
}

/// `Report (conflict copy, Dhruv's Mac, 2026-12-23).pdf`
fn conflict_name(name: &str, device: &str, now_ms: i64) -> String {
    let date = &iso_from_unix_millis(now_ms)[..10];
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} (conflict copy, {device}, {date}).{ext}"),
        _ => format!("{name} (conflict copy, {device}, {date})"),
    }
}

impl Sync {
    /// `state` is a file of the device's own (the last-synced view); `remote_root` is the Drive folder to mirror.
    pub fn open(drive: Arc<Drive>, local_root: &Path, remote_root: &str, state: &Path, device: &str) -> Result<Self, Error> {
        fs::create_dir_all(local_root).map_err(io)?;
        let db = Connection::open(state).map_err(db_err)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS remote (id TEXT PRIMARY KEY, json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS base (path TEXT PRIMARY KEY, node TEXT NOT NULL, kind TEXT NOT NULL, rev TEXT, size INTEGER NOT NULL, mtime INTEGER NOT NULL);",
        )
        .map_err(db_err)?;
        let s = Sync { drive, local_root: local_root.to_path_buf(), remote_root: remote_root.into(), db, device: device.into() };
        // A different Drive folder or account than last time: start the comparison afresh
        let key = format!("{}:{}", s.drive.account.id, remote_root);
        if s.kv("root")?.as_deref() != Some(key.as_str()) {
            s.db.execute_batch("DELETE FROM remote; DELETE FROM base; DELETE FROM kv;").map_err(db_err)?;
            s.set_kv("root", &key)?;
        }
        Ok(s)
    }

    fn kv(&self, k: &str) -> Result<Option<String>, Error> {
        self.db.query_row("SELECT v FROM kv WHERE k = ?", [k], |r| r.get(0)).optional().map_err(db_err)
    }

    fn set_kv(&self, k: &str, v: &str) -> Result<(), Error> {
        self.db.execute("INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT (k) DO UPDATE SET v = ?2", [k, v]).map_err(db_err)?;
        Ok(())
    }

    // ─── The three views ─────────────────────────────────────────────────────

    /// Brings the copy of Drive's tree up to date.
    fn pull(&self) -> Result<(), Error> {
        let mut cursor: u64 = self.kv("cursor")?.and_then(|c| c.parse().ok()).unwrap_or(0);
        loop {
            let c = self.drive.changes(cursor)?;
            let tx = self.db.unchecked_transaction().map_err(db_err)?;
            for n in &c.nodes {
                if n.purged {
                    tx.execute("DELETE FROM remote WHERE id = ?", [&n.id]).map_err(db_err)?;
                    self.drive.forget(&n.id);
                } else {
                    tx.execute("INSERT INTO remote (id, json) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET json = ?2", params![n.id, serde_json::to_string(n).unwrap()])
                        .map_err(db_err)?;
                    self.drive.remember(n);
                }
            }
            tx.execute("INSERT INTO kv (k, v) VALUES ('cursor', ?1) ON CONFLICT (k) DO UPDATE SET v = ?1", [c.cursor.to_string()]).map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            cursor = c.cursor;
            if !c.more {
                return Ok(());
            }
        }
    }

    /// Drive's tree under the synced folder, by path. Things in Trash (or inside a folder in Trash) aren't there.
    fn remote_view(&self, report: &mut Report) -> Result<BTreeMap<String, Remote>, Error> {
        let mut stmt = self.db.prepare("SELECT json FROM remote").map_err(db_err)?;
        let nodes: Vec<Node> = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(db_err)?.filter_map(|j| j.ok().and_then(|j| serde_json::from_str(&j).ok())).collect();
        let mut children: HashMap<String, Vec<&Node>> = HashMap::new();
        for n in &nodes {
            if let Some(p) = &n.parent_id {
                children.entry(p.clone()).or_default().push(n);
            }
        }
        let mut out = BTreeMap::new();
        let mut stack = vec![(self.remote_root.clone(), String::new())];
        while let Some((folder, path)) = stack.pop() {
            let mut kids: Vec<&&Node> = children.get(&folder).map(|v| v.iter().collect()).unwrap_or_default();
            kids.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            let mut taken = BTreeSet::new();
            for n in kids {
                if n.trashed_at.is_some() || (n.kind == "file" && n.revision.is_none()) {
                    continue;
                }
                let meta = match self.drive.open(n) {
                    Ok(i) => i.meta,
                    Err(e) => {
                        report.errors.push(format!("A file in Drive couldn't be opened ({e})."));
                        continue;
                    }
                };
                let clean: String = meta.name.replace(['/', '\\', '\0'], "_").nfc().collect();
                if clean.is_empty() || clean == "." || clean == ".." || ignored(&clean) {
                    continue;
                }
                // Two items with the same name in one folder: the later one gets its id's start added on disk
                let name = if taken.insert(clean.to_lowercase()) { clean } else { format!("{clean} ({})", &n.id[..8]) };
                let p = join(&path, &name);
                let kind = if n.is_folder() { K::Folder } else { K::File };
                if kind == K::Folder {
                    stack.push((n.id.clone(), p.clone()));
                }
                out.insert(p, Remote {
                    id: n.id.clone(),
                    kind,
                    rev: n.revision.as_ref().map(|r| r.id.clone()),
                    size: meta.size.unwrap_or(0),
                    modified: meta.modified.clone(),
                    node: (*n).clone(),
                });
            }
        }
        Ok(out)
    }

    fn local_view(&self) -> Result<BTreeMap<String, Local>, Error> {
        let mut out = BTreeMap::new();
        let mut stack = vec![(self.local_root.clone(), String::new())];
        while let Some((dir, path)) = stack.pop() {
            for e in fs::read_dir(&dir).map_err(io)? {
                let e = e.map_err(io)?;
                let Some(name) = e.file_name().to_str().map(|n| n.nfc().collect::<String>()) else { continue };
                if ignored(&name) {
                    continue;
                }
                let Ok(m) = fs::symlink_metadata(e.path()) else { continue };
                if m.file_type().is_symlink() {
                    continue;
                }
                let p = join(&path, &name);
                if m.is_dir() {
                    stack.push((e.path(), p.clone()));
                    out.insert(p, Local { kind: K::Folder, size: 0, mtime: 0, disk: e.path() });
                } else if m.is_file() {
                    out.insert(p, Local { kind: K::File, size: m.len(), mtime: mtime_ms(&m), disk: e.path() });
                }
            }
        }
        Ok(out)
    }

    fn base_view(&self) -> Result<BTreeMap<String, Base>, Error> {
        let mut stmt = self.db.prepare("SELECT path, node, kind, rev, size, mtime FROM base").map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, Base {
                    node: r.get(1)?,
                    kind: if r.get::<_, String>(2)? == "folder" { K::Folder } else { K::File },
                    rev: r.get(3)?,
                    size: r.get::<_, i64>(4)? as u64,
                    mtime: r.get(5)?,
                }))
            })
            .map_err(db_err)?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    fn set_base(&self, path: &str, b: &Base) -> Result<(), Error> {
        self.db
            .execute(
                "INSERT INTO base (path, node, kind, rev, size, mtime) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (path) DO UPDATE SET node = ?2, kind = ?3, rev = ?4, size = ?5, mtime = ?6",
                params![path, b.node, if b.kind == K::Folder { "folder" } else { "file" }, b.rev, b.size as i64, b.mtime],
            )
            .map_err(db_err)?;
        Ok(())
    }

    fn drop_base(&self, path: &str) -> Result<(), Error> {
        self.db.execute("DELETE FROM base WHERE path = ?1 OR path LIKE ?2", params![path, format!("{path}/%")]).map_err(db_err)?;
        Ok(())
    }

    fn move_base(&self, from: &str, to: &str) -> Result<(), Error> {
        self.db.execute("UPDATE base SET path = ?2 WHERE path = ?1", params![from, to]).map_err(db_err)?;
        self.db
            .execute("UPDATE base SET path = ?2 || substr(path, ?3) WHERE path LIKE ?1", params![format!("{from}/%"), to, from.len() as i64 + 1])
            .map_err(db_err)?;
        Ok(())
    }

    fn disk(&self, path: &str) -> PathBuf {
        path.split('/').fold(self.local_root.clone(), |p, part| p.join(part))
    }

    // ─── One pass ────────────────────────────────────────────────────────────

    /// Brings both sides up to date. Safe to call again at any time; an interrupted pass is finished by the next.
    pub fn run(&self, progress: &mut dyn Progress) -> Result<Report, Error> {
        let mut report = Report::default();
        self.pull()?;
        // Moves first: each changes paths, so look again after them
        for _ in 0..20 {
            let (b, l, r) = (self.base_view()?, self.local_view()?, self.remote_view(&mut report)?);
            if !self.one_move(&b, &l, &r, &mut report)? {
                break;
            }
            self.pull()?;
        }
        let (b, l, r) = (self.base_view()?, self.local_view()?, self.remote_view(&mut report)?);
        let paths: BTreeSet<&String> = b.keys().chain(l.keys()).chain(r.keys()).collect();
        // Parents before children (BTreeSet order puts "a" before "a/b")
        for path in paths {
            if let Err(e) = self.reconcile(path, b.get(path), l.get(path), r.get(path), &b, &l, &r, &mut report, progress) {
                if matches!(e, Error::Network(_) | Error::Http { status: 401, .. }) {
                    return Err(e);
                }
                report.errors.push(format!("{path}: {e}"));
            }
        }
        Ok(report)
    }

    fn local_same(b: &Base, l: &Local) -> bool {
        b.kind == l.kind && (l.kind == K::Folder || (b.size == l.size && b.mtime == l.mtime))
    }

    fn remote_same(b: &Base, r: &Remote) -> bool {
        b.node == r.id && b.kind == r.kind && b.rev == r.rev
    }

    /// Finds and makes one move (on either side). Returns whether it made one.
    fn one_move(&self, b: &BTreeMap<String, Base>, l: &BTreeMap<String, Local>, r: &BTreeMap<String, Remote>, report: &mut Report) -> Result<bool, Error> {
        // Moved in Drive: a node we synced is now at another path, and the copy on disk is untouched
        let by_node: HashMap<&str, (&String, &Remote)> = r.iter().map(|(p, x)| (x.id.as_str(), (p, x))).collect();
        for (old, base) in b {
            let Some((new, rem)) = by_node.get(base.node.as_str()) else { continue };
            if *new == old || l.contains_key(*new) || b.contains_key(*new) {
                continue;
            }
            let Some(here) = l.get(old) else { continue };
            if !Self::local_same(base, here) || (base.kind == K::File && base.rev != rem.rev) {
                continue;
            }
            if let Some(parent) = self.disk(new).parent() {
                fs::create_dir_all(parent).map_err(io)?;
            }
            fs::rename(&here.disk, self.disk(new)).map_err(io)?;
            self.move_base(old, new)?;
            report.moved.push(format!("{old} → {new}"));
            return Ok(true);
        }
        // Moved on disk: something synced is gone from its path, and a new path holds the same thing
        for (old, base) in b {
            // Gone from disk (but not because the folder above it went: that folder's move covers it)
            let up = parent_of(old);
            if l.contains_key(old) || (!up.is_empty() && !l.contains_key(up)) {
                continue;
            }
            let Some(rem) = r.get(old) else { continue };
            if !Self::remote_same(base, rem) {
                continue;
            }
            let same = |new: &String, x: &Local| -> bool {
                if b.contains_key(new) || r.contains_key(new) || x.kind != base.kind {
                    return false;
                }
                match base.kind {
                    K::File => x.size == base.size && x.mtime == base.mtime && name_ext(new) == name_ext(old),
                    K::Folder => {
                        // The same names and sizes directly inside
                        let was: BTreeSet<(&str, u64)> = b.iter().filter(|(p, _)| parent_of(p) == old).map(|(p, x)| (name_of(p), x.size)).collect();
                        let now: BTreeSet<(&str, u64)> = l.iter().filter(|(p, _)| parent_of(p) == new.as_str()).map(|(p, x)| (name_of(p), x.size)).collect();
                        !was.is_empty() && was == now
                    }
                }
            };
            let found: Vec<&String> = l.iter().filter(|(p, x)| same(p, x)).map(|(p, _)| p).collect();
            if found.len() != 1 {
                continue;
            }
            let new = found[0];
            let parent = parent_of(new);
            let parent_id = if parent.is_empty() { self.remote_root.clone() } else {
                match r.get(parent) { Some(p) if p.kind == K::Folder => p.id.clone(), _ => continue }
            };
            if parent_of(old) != parent {
                self.drive.move_to(&rem.id, &parent_id)?;
            }
            if name_of(old) != name_of(new) {
                self.drive.rename(&rem.id, name_of(new))?;
            }
            self.move_base(old, new)?;
            report.moved.push(format!("{old} → {new}"));
            return Ok(true);
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile(&self, path: &str, b: Option<&Base>, l: Option<&Local>, r: Option<&Remote>, bs: &BTreeMap<String, Base>, ls: &BTreeMap<String, Local>, rs: &BTreeMap<String, Remote>, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        // Something above it was removed in this pass: the folder's own decision covers it
        let parent = parent_of(path);
        if !parent.is_empty() && !self.disk(parent).is_dir() && r.is_none() {
            self.drop_base(path)?;
            return Ok(());
        }
        let l_changed = match (b, l) {
            (Some(b), Some(l)) => !Self::local_same(b, l),
            (None, None) => false,
            _ => true,
        };
        let r_changed = match (b, r) {
            (Some(b), Some(r)) => !Self::remote_same(b, r),
            (None, None) => false,
            _ => true,
        };
        match (l, r) {
            (None, None) => self.drop_base(path),
            // Only on disk
            (Some(l), None) => {
                if b.is_some() && !l_changed {
                    // Removed from Drive and untouched here: remove here, unless a folder still holds changes
                    if l.kind == K::Folder && self.changed_under(path, bs, ls) {
                        self.drop_base(path)?;
                        return self.create_remote(path, l, report, progress);
                    }
                    remove_local(&l.disk)?;
                    self.drop_base(path)?;
                    report.removed_here.push(path.into());
                    Ok(())
                } else {
                    self.create_remote(path, l, report, progress)
                }
            }
            // Only in Drive
            (None, Some(r)) => {
                if b.is_some() && !r_changed {
                    if r.kind == K::Folder && self.changed_under_remote(path, bs, rs) {
                        self.drop_base(path)?;
                        return self.create_local(path, r, report, progress);
                    }
                    self.drive.trash(&r.id)?;
                    self.drop_base(path)?;
                    report.trashed_in_drive.push(path.into());
                    Ok(())
                } else {
                    self.create_local(path, r, report, progress)
                }
            }
            (Some(l), Some(r)) => {
                if l.kind == K::Folder && r.kind == K::Folder {
                    return self.set_base(path, &Base { node: r.id.clone(), kind: K::Folder, rev: None, size: 0, mtime: 0 });
                }
                if l.kind != r.kind {
                    // A file on one side and a folder on the other: the file is renamed aside
                    let (aside, _) = self.aside(path);
                    if l.kind == K::File {
                        fs::rename(&l.disk, self.disk(&aside)).map_err(io)?;
                        self.create_remote(&aside, &Local { disk: self.disk(&aside), ..l.clone() }, report, progress)?;
                        report.conflicts.push(aside);
                        return self.create_local(path, r, report, progress);
                    }
                    self.drive.rename(&r.id, name_of(&aside))?;
                    report.conflicts.push(aside);
                    return self.create_remote(path, l, report, progress);
                }
                match (l_changed, r_changed) {
                    (false, false) => Ok(()),
                    (true, false) => {
                        if b.is_none() {
                            // The same name appeared on both sides since the last pass
                            return self.conflict(path, l, r, report, progress);
                        }
                        self.upload(path, l, Some(&r.id), report, progress)
                    }
                    (false, true) => self.download(path, r, report, progress),
                    (true, true) => {
                        if l.size == r.size && Some(l.mtime) == r.modified.as_deref().and_then(parse_iso_ms) {
                            // The same file arrived on both sides (a first sync of a copied folder)
                            return self.set_base(path, &Base { node: r.id.clone(), kind: K::File, rev: r.rev.clone(), size: l.size, mtime: l.mtime });
                        }
                        self.conflict(path, l, r, report, progress)
                    }
                }
            }
        }
    }

    fn changed_under(&self, folder: &str, bs: &BTreeMap<String, Base>, ls: &BTreeMap<String, Local>) -> bool {
        ls.iter().filter(|(p, _)| under(p, folder)).any(|(p, l)| bs.get(p).is_none_or(|b| !Self::local_same(b, l)))
    }

    fn changed_under_remote(&self, folder: &str, bs: &BTreeMap<String, Base>, rs: &BTreeMap<String, Remote>) -> bool {
        rs.iter().filter(|(p, _)| under(p, folder)).any(|(p, r)| bs.get(p).is_none_or(|b| !Self::remote_same(b, r)))
    }

    /// A free name next to `path` for a conflict copy.
    fn aside(&self, path: &str) -> (String, String) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
        let mut name = conflict_name(name_of(path), &self.device, now);
        let mut n = 2;
        while self.disk(&join(parent_of(path), &name)).exists() {
            name = conflict_name(&format!("{} {n}", name_of(path)), &self.device, now);
            n += 1;
        }
        (join(parent_of(path), &name), name)
    }

    /// Both sides changed one file: Drive's version keeps the name; the one on disk becomes a conflict copy (and is
    /// uploaded as one), so both are kept everywhere.
    fn conflict(&self, path: &str, l: &Local, r: &Remote, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        let (aside, _) = self.aside(path);
        fs::rename(&l.disk, self.disk(&aside)).map_err(io)?;
        self.create_remote(&aside, &Local { disk: self.disk(&aside), ..l.clone() }, report, progress)?;
        report.conflicts.push(aside);
        self.download(path, r, report, progress)
    }

    fn folder_id(&self, path: &str) -> Result<String, Error> {
        if path.is_empty() {
            return Ok(self.remote_root.clone());
        }
        self.db.query_row("SELECT node FROM base WHERE path = ?1 AND kind = 'folder'", [path], |r| r.get(0)).optional().map_err(db_err)?.ok_or(Error::NotStarted)
    }

    fn create_remote(&self, path: &str, l: &Local, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        if l.kind == K::Folder {
            let item = self.drive.create_folder(&self.folder_id(parent_of(path))?, name_of(path))?;
            return self.set_base(path, &Base { node: item.node.id, kind: K::Folder, rev: None, size: 0, mtime: 0 });
        }
        self.upload(path, l, None, report, progress)
    }

    fn upload(&self, path: &str, l: &Local, existing: Option<&str>, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        let mut f = fs::File::open(&l.disk).map_err(io)?;
        let m = f.metadata().map_err(io)?;
        let (size, mtime) = (m.len(), mtime_ms(&m));
        let meta = Meta { v: 1, name: name_of(path).into(), kind: Kind::File, media_type: Some(media_type(name_of(path))), size: Some(size), modified: Some(iso_from_unix_millis(mtime)) };
        let target = match existing {
            Some(id) => UploadTarget::NewVersion { file: id.into() },
            None => UploadTarget::NewFile { parent: self.folder_id(parent_of(path))? },
        };
        let node = self.drive.upload(target, meta, size, &mut f, None, &mut |done| { progress.file(path, done, size); true })?;
        // Changed again while it was being sent: the next pass sends the newer copy
        let after = fs::metadata(&l.disk).map(|m| mtime_ms(&m)).unwrap_or(mtime);
        self.set_base(path, &Base { node: node.id, kind: K::File, rev: node.revision.map(|r| r.id), size, mtime: if after == mtime { mtime } else { -1 } })?;
        report.uploaded.push(path.into());
        Ok(())
    }

    fn create_local(&self, path: &str, r: &Remote, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        if r.kind == K::Folder {
            fs::create_dir_all(self.disk(path)).map_err(io)?;
            return self.set_base(path, &Base { node: r.id.clone(), kind: K::Folder, rev: None, size: 0, mtime: 0 });
        }
        self.download(path, r, report, progress)
    }

    /// Writes Drive's version to a temporary file next to it, then swaps it in, so a half-written file never shows.
    fn download(&self, path: &str, r: &Remote, report: &mut Report, progress: &mut dyn Progress) -> Result<(), Error> {
        let dest = self.disk(path);
        let dir = dest.parent().ok_or(Error::NotStarted)?.to_path_buf();
        fs::create_dir_all(&dir).map_err(io)?;
        let tmp = dir.join(format!("{TEMP_PREFIX}{}.part", crate::drive::new_id()));
        let result = (|| {
            let mut f = fs::File::create(&tmp).map_err(io)?;
            let total = r.size;
            let meta = self.drive.download(&r.node, &mut f, &mut |done| { progress.file(path, done, total); true })?;
            f.sync_all().map_err(io)?;
            drop(f);
            if let Some(ms) = meta.modified.as_deref().and_then(parse_iso_ms) {
                let t = UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64);
                let _ = fs::File::options().write(true).open(&tmp).and_then(|f| f.set_modified(t));
            }
            fs::rename(&tmp, &dest).map_err(io)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        let m = fs::metadata(&dest).map_err(io)?;
        self.set_base(path, &Base { node: r.id.clone(), kind: K::File, rev: r.rev.clone(), size: m.len(), mtime: mtime_ms(&m) })?;
        report.downloaded.push(path.into());
        Ok(())
    }
}

fn name_ext(path: &str) -> String {
    name_of(path).rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

fn remove_local(p: &Path) -> Result<(), Error> {
    if p.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) }.map_err(io)
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

fn db_err(e: rusqlite::Error) -> Error {
    Error::Io(format!("sync state: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_times() {
        assert!(ignored(".DS_Store") && ignored("._photo.jpg") && ignored("~$Report.docx") && ignored(".vaultspec-1.part"));
        assert!(!ignored("photo.jpg") && !ignored(".env"));
        assert_eq!(conflict_name("Report.pdf", "Dhruv’s Mac", 1_798_000_000_000), "Report (conflict copy, Dhruv’s Mac, 2026-12-23).pdf");
        assert_eq!(conflict_name("Makefile", "Mac", 0), "Makefile (conflict copy, Mac, 1970-01-01)");
        for ms in [0i64, 1_798_029_565_862, 951_782_400_000, 4_107_542_399_999] {
            assert_eq!(parse_iso_ms(&iso_from_unix_millis(ms)), Some(ms));
        }
        assert_eq!(parse_iso_ms("2026-12-20T09:30:00Z"), Some(1_797_759_000_000));
        assert!(under("a/b", "a") && !under("ab", "a") && !under("a", "a"));
    }
}
