//! VaultSpec Drive for the apps (Android, iPhone, and the desktop sync app): the Drive file format, the Drive API
//! client and the sync engine, in one place so every app reads and writes files the same way as the web.

pub mod api;
pub mod drive;
#[cfg(feature = "sync")]
pub mod sync;
pub mod vsd;
pub mod vsp;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("could not decrypt")]
    Decrypt,
    #[error("unsupported version")]
    Version,
    #[error("bad encoding")]
    Encoding,
    #[error("the file was changed or is incomplete")]
    Damaged,
    #[error("too big")]
    TooBig,
    #[error("{message}")]
    Http { status: u16, code: String, message: String },
    #[error("can't reach VaultSpec: {0}")]
    Network(String),
    #[error("{0}")]
    Io(String),
    #[error("Drive isn't open yet")]
    NotStarted,
    #[error("{0}")]
    Setup(String),
    #[error("cancelled")]
    Cancelled,
    #[error("This version isn't signed by {0}. It wasn't opened.")]
    Unsigned(String),
}
