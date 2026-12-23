# VaultSpec Drive core

The part of VaultSpec Drive the apps share: the Drive file format (spec/drive.md), the client for the Drive and Mail
APIs, and the sync engine the desktop app uses. Android and iPhone use it through bindings; the desktop app uses it
directly. Files are encrypted and decrypted only on the device.

- `core/src/vsp.rs`, `vsd.rs`: the format. `cargo test` opens `spec/vsd-vectors.json`, made by the web app.
- `core/src/drive.rs`: one signed-in drive (sign-in itself stays with the vaultspec-account library in each app).
  `Drive::for_backup` is a drive that can only add files to one folder, from a `BackupGrant` (that folder's key and the
  signing keys), for photo backup while the app is locked (`BackupClient` in the bindings).
- `core/src/sync.rs` (feature `sync`): keeps a folder on disk and a folder in Drive the same.

Tests against a local Drive and Mail stack: `VSD_LIVE=<session file> cargo test --features sync -- --ignored`.

Licensed under GPL-3.0-only.
