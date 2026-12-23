# VaultSpec Drive format, version 1

Status: D0 approved; sharing details added in D3. Reference code: `web/src/crypto/vsd.ts`. Vectors: `spec/vsd-vectors.json` (made by
`web/scripts/vectors.ts`; every port must open them).

Drive uses only the VaultSpec protocol primitives that Pass and Mail already use (`vsp.ts`):

- AES-256-GCM with a 12-byte random nonce; envelopes are `{ v: 1, n, c }` (base64url nonce and ciphertext with tag).
- HKDF-SHA-256 with no salt, the info string being the label below.
- X-Wing (ML-KEM-768 + X25519) to wrap keys to a person; Ed25519 + ML-DSA-65 to sign (both must verify).
- Argon2id for link passwords.

Every encryption binds a label (associated data) naming what it is and which ids it belongs to, so nothing sealed for
one place can be passed off in another.

## What the server sees

The tree's shape (which node is inside which), node ids, encrypted sizes, times, the SHA-256 of each encrypted
chunk, who a node is shared with, and link ids. It never sees names, file types, sizes before encryption, content,
thumbnails or any key. (A chunk's hash says nothing about its content: every chunk is sealed with a fresh random
nonce.)

## Keys

| Key | Made | Sealed with | Label |
|---|---|---|---|
| Drive key | once per account, 32 random bytes | the account key, as the account's `drive` product key (the same mechanism as Mail's) | (account library) |
| Root folder key | once per account | the drive key | `vsd:v1:root-key:<userId>` |
| Node key (folder or file) | per node | its parent folder's key | `vsd:v1:node-key:<nodeId>:<parentId>` |
| Content key | per file revision | derived: HKDF(file key, label) | `vsd:v1:content:<fileId>:<revisionId>` |

Moving a node re-seals its node key under the new parent; nothing else changes. Renaming re-seals its metadata.

## Metadata

`{ v: 1, name, kind: "file" | "folder", type?, size?, modified? }` as JSON, sealed with the node's own key,
label `vsd:v1:meta:<nodeId>`. `size` is the size before encryption; `modified` is ISO 8601 from the source device.

## File content

- Content is split into chunks of 4 MiB (4,194,304 bytes); the last may be shorter. An empty file is one empty chunk.
- Chunk blob: `0x01 | nonce (12) | AES-256-GCM(content key, chunk)`, label
  `vsd:v1:chunk:<fileId>:<revisionId>:<index>:<last>` where `last` is `1` for the final chunk, else `0`. A chunk
  can't be moved to another position, file or revision, and a file can't be cut short at a chunk boundary.
- **Manifest** per revision: `{ v: 1, size, chunks: [{ size, hash }], author, created }`, where `hash` is the
  base64url SHA-256 of each encrypted chunk blob. Sealed with the content key, label `vsd:v1:manifest:<fileId>:<revisionId>`.
  Readers check every chunk's hash against the manifest before decrypting, and the total against `size`.
- **Revision signature:** the author signs `"vsd:v1:revision:<fileId>:<revisionId>:" || SHA-256(manifest JSON bytes)`
  with their address keys. Readers verify it against the author's published keys (the Mail directory), so in a
  shared folder everyone can see who wrote each version.
- **Storing chunks:** each chunk is stored under its number and the base64url SHA-256 of its blob, and every attempt
  at sending a chunk is a separate object. When a version is committed the device lists the hash of each chunk (the
  same hashes as in the manifest), and the server checks that each of those objects is there at its exact size, then
  deletes any other copies. So a late copy from a dropped connection can never replace the chunk the device signed.
- **Thumbnail** (made on the device): sealed with the content key, label `vsd:v1:thumbnail:<fileId>:<revisionId>`.

## Sharing with a VaultSpec address

The sharer looks up the recipient's address key in the directory, checks its signature (as Mail does before sending),
and wraps the shared node's key with X-Wing:

`{ v: 1, keyId, kem, n, c }`: `kem` is the X-Wing ciphertext; `n, c` seal the node key with
HKDF(shared secret, label), label `vsd:v1:share-key:<shareId>:<keyId>`.

The recipient opens it with their address private key (sealed under their Mail key) and then reads the shared
subtree with the ordinary node keys below it. `keyId` is the id of the recipient's address key in the Mail directory.

- **Roles:** view, or edit (also add files, folders and versions inside, and rename what's inside). Only the owner
  shares, moves, trashes or deletes. What editors add counts towards the owner's storage, and each version is signed
  by whoever wrote it.
- **Removing someone** stops the server handing them anything at once, and marks the shared node as needing new
  keys. The owner's device then gives every node in that subtree a new key (re-sealing each node key under its new
  parent key and each name under its new key), re-wraps the subtree's other shares and links to the new keys, and
  the server swaps all of it in one step. Uploads in progress inside the subtree are cancelled. Anything written
  afterwards can't be opened with the keys the removed person kept.
- **Key epochs:** a node's key has an epoch, starting at 0 and going up by one each time it's replaced. A version
  records the epoch of the file key it was written with. When a file key is replaced, the old one is sealed with the
  new one, label `vsd:v1:prior-key:<nodeId>:<epoch>` (the epoch of the old key), so older versions still open for
  anyone with the current key.

## Public links

- A link is `https://drive.vaultspec.me/s/<linkId>#<secret>`. The 32-byte secret is in the fragment, which browsers
  never send to the server.
- Link key = HKDF(secret, label `vsd:v1:link:<linkId>`); with a password, HKDF(secret || Argon2id(password), same label).
  Argon2id: password NFKC-normalised, 16-byte random salt stored with the link, t = 3, m = 64 MiB, p = 1, 32 bytes.
- The shared node's key is sealed with the link key, label `vsd:v1:link-node-key:<linkId>:<nodeId>`.
- Expiry and download limits are kept by the server, which can refuse to hand out the sealed key; they don't depend
  on the visitor's browser. Opening a file through a link counts one download; the chunk URLs need a short-lived
  grant that comes with that count, so they can't be fetched around it.
- So the owner can copy the link again and re-wrap it after new keys, the device keeps `{ secret, key }` (the link
  key) sealed with the owner's root folder key, label `vsd:v1:link-owner:<linkId>`. The password itself is never kept.
- A link opens only the current version of each file. Visitors have no account to look up authors' keys with, so
  they rely on the link key: only someone holding it (or the owner) could have sealed what they open.

## Storage accounting

The server counts encrypted bytes (chunk blobs, manifests, thumbnails, sealed metadata) for every live node,
including old revisions and trash, and adds the account's Mail storage to the same total.

## Open for review

- 4 MiB chunks: a balance between request count and memory; phones may upload one chunk at a time.
- Removing someone gives the subtree new keys straight away (D3) rather than only when files next change; existing
  content isn't re-encrypted, since the removed person may already have downloaded it.
