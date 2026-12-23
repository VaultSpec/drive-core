//! HTTP to the Drive and Mail APIs. Sign-in stays in each app (the vaultspec-account library); the app hands the core
//! a [`Session`] that gives the current access token and renews it once when the server says it expired.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::vsp::{Envelope, KeysJson, Signature};
use crate::Error;

pub trait Session: Send + Sync {
    fn access_token(&self) -> String;
    /// The token was refused: renew it (once) and return the new one.
    fn renew(&self) -> Result<String, Error>;
}

#[derive(Clone)]
pub struct Api {
    drive: String,
    mail: String,
    session: Arc<dyn Session>,
    pool: Arc<Mutex<Pool>>,
}

/// The HTTP agent and when it was last asked for. Servers (and load balancers in front of them) close a connection
/// that has sat idle for a while: Fastify after 72 seconds, most balancers after 60. ureq 2 reuses a pooled
/// connection without knowing that, and retries on a fresh one only for methods that are safe to repeat, so a POST
/// such as starting an upload fails as if offline. Repeating that POST could start the upload twice; instead, once
/// the agent has been idle longer than any server keeps a connection, it is replaced, and with it its pool.
struct Pool {
    agent: ureq::Agent,
    used: Instant,
}

/// Well under the shortest idle close above.
const POOL_IDLE: Duration = Duration::from_secs(30);

fn new_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(120))
        // One idle connection per host: the one kept is always the most recently used, so "idle since the agent was
        // last used" bounds how long it has sat
        .max_idle_connections_per_host(1)
        .user_agent(concat!("vaultspec-drive-core/", env!("CARGO_PKG_VERSION")))
        .build()
}

#[derive(Clone, Copy)]
pub enum Service {
    Drive,
    Mail,
}

impl Api {
    pub fn new(drive_url: &str, mail_url: &str, session: Arc<dyn Session>) -> Self {
        let pool = Arc::new(Mutex::new(Pool { agent: new_agent(), used: Instant::now() }));
        Api { drive: drive_url.trim_end_matches('/').into(), mail: mail_url.trim_end_matches('/').into(), session, pool }
    }

    /// The agent for the next request: a new one (with no pooled connections) after a quiet spell.
    fn agent(&self) -> ureq::Agent {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if p.used.elapsed() > POOL_IDLE {
            p.agent = new_agent();
        }
        p.used = Instant::now();
        p.agent.clone()
    }

    fn send(&self, service: Service, method: &str, path: &str, body: Option<&Value>, token: &str) -> Result<ureq::Response, ureq::Error> {
        let base = match service {
            Service::Drive => &self.drive,
            Service::Mail => &self.mail,
        };
        let req = self.agent().request(method, &format!("{base}{path}")).set("authorization", &format!("Bearer {token}"));
        match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        }
    }

    pub fn json<T: DeserializeOwned>(&self, service: Service, method: &str, path: &str, body: Option<Value>) -> Result<T, Error> {
        let mut res = self.send(service, method, path, body.as_ref(), &self.session.access_token());
        if let Err(ureq::Error::Status(401, _)) = res {
            let token = self.session.renew()?;
            res = self.send(service, method, path, body.as_ref(), &token);
        }
        match res {
            Ok(r) => r.into_json().map_err(|_| Error::Encoding),
            Err(e) => Err(http_error(e)),
        }
    }

    pub fn drive<T: DeserializeOwned>(&self, method: &str, path: &str, body: Option<Value>) -> Result<T, Error> {
        self.json(Service::Drive, method, path, body)
    }

    pub fn mail<T: DeserializeOwned>(&self, method: &str, path: &str, body: Option<Value>) -> Result<T, Error> {
        self.json(Service::Mail, method, path, body)
    }

    /// A chunk straight to storage, on a signed URL that takes only those bytes.
    pub fn put_blob(&self, url: &str, blob: &[u8]) -> Result<(), Error> {
        self.agent().put(url).set("content-length", &blob.len().to_string()).send_bytes(blob).map(|_| ()).map_err(http_error)
    }

    pub fn get_blob(&self, url: &str, expect: u64) -> Result<Vec<u8>, Error> {
        let res = self.agent().get(url).call().map_err(http_error)?;
        let mut out = Vec::with_capacity(expect as usize);
        res.into_reader().take(expect + 1).read_to_end(&mut out).map_err(|_| Error::Network("The download stopped.".into()))?;
        Ok(out)
    }
}

fn http_error(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(status, res) => {
            let body: Value = res.into_json().unwrap_or(Value::Null);
            Error::Http {
                status,
                code: body["error"].as_str().unwrap_or("error").into(),
                message: body["message"].as_str().map(String::from).unwrap_or_else(|| format!("The server returned {status}")),
            }
        }
        ureq::Error::Transport(t) => Error::Network(t.to_string()),
    }
}

// ─── What the Drive API sends ────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RevisionRef {
    pub id: String,
    pub size: u64,
    pub chunk_count: usize,
    pub author: Option<String>,
    pub committed_at: Option<String>,
    pub thumbnail: bool,
    pub key_epoch: u32,
}

/// A file or folder as the server has it: everything secret is sealed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub node_key: Option<Envelope>,
    pub meta: Option<Envelope>,
    pub seq: u64,
    pub key_epoch: u32,
    #[serde(default)]
    pub rekey_needed: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub trashed_at: Option<String>,
    #[serde(default)]
    pub purged: bool,
    pub revision: Option<RevisionRef>,
}

pub fn node_to_json(n: &Node) -> String {
    serde_json::to_string(n).expect("a node serialises")
}

pub fn node_from_json(s: &str) -> Result<Node, Error> {
    serde_json::from_str(s).map_err(|_| Error::Encoding)
}

impl Node {
    pub fn is_folder(&self) -> bool {
        self.kind == "folder"
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub used: u64,
    pub limit: u64,
    #[serde(default)]
    pub max_file: Option<u64>,
    #[serde(default)]
    pub plan: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DriveInfo {
    pub root: Node,
    pub usage: Usage,
}

#[derive(Debug, Deserialize)]
pub struct Changes {
    pub nodes: Vec<Node>,
    pub cursor: u64,
    pub more: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revision {
    pub id: String,
    pub file_id: String,
    pub size: u64,
    pub chunk_count: usize,
    pub author: String,
    pub key_epoch: u32,
    pub manifest: Envelope,
    pub signature: Signature,
    pub thumbnail: Option<Envelope>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressKeyRecord {
    pub id: String,
    pub address: String,
    pub private_keys: Envelope,
    pub active: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryEntry {
    pub id: String,
    pub public_keys: KeysJson,
    pub signature: Signature,
}
