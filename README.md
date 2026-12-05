# CertVerify proofs: the independent copy

This repository keeps an independent, encrypted copy of the public proof (the proof receipt) of
every document registered with CertVerify. A workflow copies new and changed proofs from
CertVerify once a day, and GitHub Pages publishes them at https://certverify-archive.github.io/proofs/.
If CertVerify, the company, disappears, documents stay checkable: the proof checker at
https://certverify-archive.github.io/checker/ finds a document's proof here from its PDF alone.

Each proof is stored under a name derived from the document's fingerprint and encrypted with a key
derived from the same fingerprint, so only someone holding the document (or its fingerprint) can
find and read its proof. Anyone else sees a heap of opaque files. A proof holds no people's names
or titles, only the document's code, fingerprints, dates, expiry and withdrawal entries, the
issuer's verified domain when there is one, and the cryptographic proofs; and a proof receipt, which
already names the fingerprint, reveals nothing more than its own copy here.

## What is in this repository

| Path | What it is | Written by |
| --- | --- | --- |
| `r/` | the encrypted proofs, one file per registered fingerprint | the daily copy |
| `state.json` | where the daily copy goes on from (`after`) | the daily copy |
| `last-sync.json` | the result of the last complete run of the daily copy | the daily copy |
| `sync.mjs` | the daily copy's script (Node 20 or later, no dependencies) | copied from CertVerify's repository |
| `.github/workflows/sync.yml` | the workflow that runs it, commits, and publishes on GitHub Pages | copied from CertVerify's repository |
| `index.html`, `README.md`, `LICENSE` | this site's page, this text, the licences | copied from CertVerify's repository |

Nobody edits `r/`, `state.json` or `last-sync.json` by hand, except to remove a file on request
(below).

## The file format

For a document whose SHA-256 fingerprint is `f` (32 bytes; `fHex` is its lowercase hex form):

- `name = hex(SHA-256(ascii("certverify-mirror/1 name ") ‖ f))`: 64 hex characters;
- `key = SHA-256(ascii("certverify-mirror/1 key ") ‖ f)`: 32 bytes, an AES-256-GCM key.

Both prefixes end with one space, followed by the 32 raw bytes of `f` (not its hex). The name does
not reveal `f`.

The file is `r/<first two characters of name>/<name>.json` and holds exactly:

```json
{"format":"certverify-mirror/1","mirroredAt":"2026-12-03T07:41:00.000Z","iv":"<base64, 12 bytes>","data":"<base64 of ciphertext followed by the 16-byte tag>"}
```

- `mirroredAt` is when this copy was made (an ISO time).
- `iv` is 12 random bytes, new each time the file is written; standard base64 with `=` padding.
- `data` is AES-256-GCM with that key and IV; the additional authenticated data is the ASCII text
  `<name>|<mirroredAt>` (the name, one `|`, and the file's `mirroredAt` exactly as written). So
  neither the name nor the date of a copy can be changed without decryption failing.
- The plaintext is the UTF-8 JSON of the proof receipt that CertVerify's route
  `/api/log/receipt?hash=<fHex>` returns for that fingerprint (format `certverify-proof/1`). When
  the same file was registered more than once, it is the earliest registration's receipt.

To read a copy by hand, for a file `document.pdf`, with Node 20 or later:

```js
import crypto from 'node:crypto';
import fs from 'node:fs';
const f = crypto.createHash('sha256').update(fs.readFileSync('document.pdf')).digest();
const sha = (prefix) => crypto.createHash('sha256').update(Buffer.concat([Buffer.from(prefix, 'ascii'), f])).digest();
const name = sha('certverify-mirror/1 name ').toString('hex');
const file = JSON.parse(fs.readFileSync(`r/${name.slice(0, 2)}/${name}.json`, 'utf8'));
const data = Buffer.from(file.data, 'base64');
const decipher = crypto.createDecipheriv('aes-256-gcm', sha('certverify-mirror/1 key '), Buffer.from(file.iv, 'base64'));
decipher.setAAD(Buffer.from(`${name}|${file.mirroredAt}`, 'ascii'));
decipher.setAuthTag(data.subarray(data.length - 16));
console.log(Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]).toString('utf8'));
```

The receipt printed can be checked with the proof checker like any saved proof receipt.

## The signature on each entry

CertVerify's route `/api/log/mirror` hands out each file with a signature, made with the same
Ed25519 key that signs CertVerify's public log summaries:

- `keyId`: the key that signed it;
- `sig`: standard, padded base64 of the Ed25519 signature over the UTF-8 bytes of the message
  `certverify-mirror-v1\n<name>\n<sha256 hex of file>`: the literal `certverify-mirror-v1`, a line
  feed, the 64-character name, a line feed, and the lowercase hex SHA-256 of the exact `file` text
  as received. Nothing follows the hash.

The daily copy writes an entry only when its signature checks out against one of the keys in
`LOG_KEYS` in `sync.mjs`, and only when that key was valid when the file was made (its
`mirroredAt` is at or after the key's `validFrom` and, when the key has a `validTo`, before it).
Retired keys stay in the list, because files keep the signature they were written with.
`LOG_KEYS` in `sync.mjs` is a copy of `LOG_KEYS` in the checker's `src/config.js`: **whenever a key
is added or rotated in the checker, `sync.mjs` must be updated in the same change** (a test in
CertVerify's repository fails until it is), and then copied here. Otherwise the daily copy skips
every file signed with the new key, and stops.

So whoever might hold CertVerify's address after the company is gone cannot overwrite the copies
here: they do not have the signing key. They cannot roll copies back either, because an entry is
written only when its signed `mirroredAt` is later than that of the copy already here. They can only
withhold updates.

## How the checker uses it

The proof checker (page, offline file and command line) is given only the PDF. It asks CertVerify
for the document's proof first. When CertVerify gives no usable proof (it cannot be reached, answers
something unexpected, says the file is not registered or not ready yet, or its proof is found
invalid), it computes the name above for the file's fingerprint, and for each earlier revision of
the file (a PDF signed after it was issued), fetches
`https://certverify-archive.github.io/proofs/r/<2>/<name>.json`, decrypts it with the key, and
checks the receipt against CertVerify's published keys and the Bitcoin blockchain. It says the date
of the copy it used: a withdrawal made after that date is not in it.

## What `sync.mjs` does

1. Reads `state.json` (`{ "after": null }` when it is missing).
2. Fetches `https://www.certverify.app/api/log/mirror`, with `?after=<after>` once there is one: at
   most 500 files a page, ordered by the time each was written, then by name.
3. Checks every entry of the page: a 64-hex `name`, an ISO `updatedAt`, a `file` in the format above,
   and a valid signature by a key valid at the file's `mirroredAt`. If more than half of a page's
   entries fail, it writes nothing from that page, prints
   `Stopped: <m> of <n> entries on this page were skipped (bad signature or format).` and exits 1.
   Otherwise it prints `Skipped <m> of <n> entries on this page.` when any failed.
4. Writes each entry that passed to `r/<2>/<name>.json`, byte for byte as received, unless the copy
   already there has the same or a later `mirroredAt` (those are counted as older, and
   `Refused <k> older copies on this page.` is printed); a copy here that cannot be read is replaced.
5. Saves `state.json` after each page: the route's `next`, or, on the last page, the place of the
   last entry on it whose name and time were valid. It is never set back.
6. Goes on with the next page, waiting 3 seconds between pages, until the last page, or 50 pages in
   one run (the next day goes on from there). A 429 answer is retried once, after 60 seconds.
7. Writes `last-sync.json`: `syncedAt`, `written`, `skipped`, `older`, `pages`, and `complete`
   (true when the last page was reached).

Any network error, other answer, unexpected content or stopped page ends the run with exit code 1.
What earlier pages wrote, and `state.json`, are kept, and the workflow still commits them, so the
next run goes on from there; `last-sync.json` is not written.

The workflow runs every day at 07:41 UTC, by hand, and on every push to `main`. After the script it
commits any change as `github-actions[bot]` (`Daily copy <date>`), and publishes the repository on
GitHub Pages (everything except `.git` and `.github`).

## Removing a file

On request, the archive organisation deletes a file by hand, by its name, like any file in this
repository. The repository's git history still keeps the earlier versions of the file; it is not
rewritten. While CertVerify still runs, a removed file comes back on the next daily copy if the
document's record still exists in CertVerify and is rewritten (it gets a new entry, such as a
withdrawal, or its proof is not final yet). So a removal also needs the record deleted in
CertVerify, or is made after CertVerify has stopped.

## Licence

The data (the files under `r/`, `state.json` and `last-sync.json`) is dedicated to the public domain
under CC0 1.0. The code and texts (`sync.mjs`, `index.html`, `README.md` and the workflow) are under
the MIT licence. See `LICENSE`.
