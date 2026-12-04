// The daily copy of CertVerify's independent copy of every document's proof (Node 20 or later, no
// dependencies). Run from the root of the proofs repository: `node sync.mjs`.
//
// It reads the already-encrypted files from CertVerify's public route /api/log/mirror, page after
// page from where the last run stopped (state.json), and writes each one to r/<2 hex>/<name>.json,
// byte for byte as received. An entry is written only when it is well formed, signed with one of
// CertVerify's log keys (LOG_KEYS below) that was valid when the file was made, and newer than the
// copy already there. A page with more than half of its entries skipped stops the run before any of
// them is written. At the end it writes last-sync.json.
//
// Settings, from the environment (tests only): SOURCE_URL replaces the base address,
// SYNC_DELAY_MS the waits, SYNC_TEST_KEYS (a JSON array in LOG_KEYS's shape) adds keys.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

/**
 * CertVerify's public keys for signed log entries: the same list as LOG_KEYS in the checker's
 * src/config.js (a unit test in CertVerify's repository keeps the two equal). Keys are never
 * removed; a retired key only gets a validTo.
 */
export const LOG_KEYS = [
  { keyId: '727c4c50', publicKey: 'qtVutp7M/FWAaZ2vvdQDxZVfwL+vSxR0vq05AnqfRwE=', validFrom: '2026-12-02T11:44:52.200Z', validTo: null },
];

const DEFAULT_SOURCE = 'https://www.certverify.app';
const MAX_PAGES = 50;
const PAGE_DELAY_MS = 3000;
const RETRY_DELAY_MS = 60000;
const FILE_FORMAT = 'certverify-mirror/1';
const SIGNED_PREFIX = 'certverify-mirror-v1';
const NAME = /^[0-9a-f]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const POSITION = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\|[0-9a-f]{64}$/;
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

class SyncError extends Error {}

/** LOG_KEYS, plus the test keys of SYNC_TEST_KEYS. */
function allKeys() {
  const keys = [...LOG_KEYS];
  if (process.env.SYNC_TEST_KEYS) {
    const extra = JSON.parse(process.env.SYNC_TEST_KEYS);
    if (Array.isArray(extra)) keys.push(...extra);
  }
  return keys;
}

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));
const delay = (fallback) => (process.env.SYNC_DELAY_MS !== undefined ? Number(process.env.SYNC_DELAY_MS) || 0 : fallback);
const filePath = (name) => path.join('r', name.slice(0, 2), `${name}.json`);

/** The parsed file of an entry when it has the right format, or null. */
function parseFile(file) {
  if (typeof file !== 'string') return null;
  try {
    const parsed = JSON.parse(file);
    if (parsed === null || typeof parsed !== 'object' || parsed.format !== FILE_FORMAT) return null;
    if (typeof parsed.mirroredAt !== 'string' || typeof parsed.iv !== 'string' || typeof parsed.data !== 'string') return null;
    return parsed;
  } catch {
    return null;
  }
}

/** Whether the entry is signed by a known key that was valid at the file's mirroredAt. */
function signatureValid(entry, mirroredAt, keys) {
  if (typeof entry.keyId !== 'string' || typeof entry.sig !== 'string') return false;
  const key = keys.find(k => k && k.keyId === entry.keyId);
  if (!key) return false;
  const at = Date.parse(mirroredAt);
  if (!(Date.parse(key.validFrom) <= at) || (key.validTo !== null && key.validTo !== undefined && !(at < Date.parse(key.validTo)))) return false;
  try {
    const digest = crypto.createHash('sha256').update(Buffer.from(entry.file, 'utf8')).digest('hex');
    const message = Buffer.from(`${SIGNED_PREFIX}\n${entry.name}\n${digest}`, 'utf8');
    const publicKey = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(key.publicKey, 'base64')]), format: 'der', type: 'spki' });
    return crypto.verify(null, message, publicKey, Buffer.from(entry.sig, 'base64'));
  } catch {
    return false;
  }
}

/** Whether an entry made at `mirroredAt` is strictly newer than the copy already at its place (or there is none readable). */
function newerThanExisting(name, mirroredAt) {
  let existing;
  try {
    existing = fs.readFileSync(filePath(name), 'utf8');
  } catch {
    return true;
  }
  let old;
  try {
    old = JSON.parse(existing);
  } catch {
    return true;
  }
  const oldTime = old && typeof old === 'object' && typeof old.mirroredAt === 'string' ? Date.parse(old.mirroredAt) : NaN;
  if (Number.isNaN(oldTime)) return true;
  return Date.parse(mirroredAt) > oldTime;
}

/** One page of the route, with one retry of a 429 answer. */
async function fetchPage(base, after) {
  const url = `${base}/api/log/mirror${after !== null ? `?after=${encodeURIComponent(after)}` : ''}`;
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await fetch(url);
    } catch (err) {
      throw new SyncError(`network error (${err && err.message ? err.message : err})`);
    }
    if (res.status === 429 && attempt === 0) {
      await sleep(delay(RETRY_DELAY_MS));
      continue;
    }
    if (res.status !== 200) throw new SyncError(`HTTP ${res.status}`);
    let body;
    try {
      body = JSON.parse(await res.text());
    } catch {
      throw new SyncError('the answer is not JSON');
    }
    if (body === null || typeof body !== 'object' || !Array.isArray(body.files)) throw new SyncError('the answer has no list of files');
    if (body.next !== null && !(typeof body.next === 'string' && POSITION.test(body.next))) throw new SyncError('the answer has no valid next');
    return body;
  }
}

function readState() {
  let text;
  try {
    text = fs.readFileSync('state.json', 'utf8');
  } catch {
    return { after: null };
  }
  const state = JSON.parse(text);
  if (state === null || typeof state !== 'object' || (state.after !== null && typeof state.after !== 'string')) throw new SyncError('state.json is not readable');
  return state;
}

export async function main() {
  const base = (process.env.SOURCE_URL || DEFAULT_SOURCE).replace(/\/+$/, '');
  const keys = allKeys();
  const totals = { written: 0, skipped: 0, older: 0, pages: 0 };
  let complete = false;
  try {
    const state = readState();
    for (;;) {
      const page = await fetchPage(base, state.after);
      totals.pages++;

      // Every check but the age, first: the page is refused as a whole when more than half fail.
      const valid = [];
      let skipped = 0;
      let lastPosition = null;
      for (const entry of page.files) {
        const e = entry !== null && typeof entry === 'object' ? entry : {};
        const placeOk = typeof e.name === 'string' && NAME.test(e.name) && typeof e.updatedAt === 'string' && ISO.test(e.updatedAt);
        if (placeOk) lastPosition = `${e.updatedAt}|${e.name}`;
        const parsed = placeOk ? parseFile(e.file) : null;
        if (!parsed || !signatureValid(e, parsed.mirroredAt, keys)) {
          skipped++;
          continue;
        }
        valid.push({ name: e.name, file: e.file, mirroredAt: parsed.mirroredAt });
      }
      const n = page.files.length;
      if (n > 0 && skipped * 2 > n) {
        console.log(`Stopped: ${skipped} of ${n} entries on this page were skipped (bad signature or format).`);
        totals.skipped += skipped;
        process.exitCode = 1;
        return;
      }

      // Then the age, entry by entry: an older or equal copy never replaces the one there.
      let older = 0;
      for (const entry of valid) {
        if (!newerThanExisting(entry.name, entry.mirroredAt)) {
          older++;
          continue;
        }
        fs.mkdirSync(path.dirname(filePath(entry.name)), { recursive: true });
        fs.writeFileSync(filePath(entry.name), entry.file);
        totals.written++;
      }
      totals.skipped += skipped;
      totals.older += older;
      if (skipped > 0) console.log(`Skipped ${skipped} of ${n} entries on this page.`);
      if (older > 0) console.log(`Refused ${older} older copies on this page.`);

      // The cursor: the route's next, or on the last page the last entry whose place was valid.
      if (typeof page.next === 'string') state.after = page.next;
      else if (lastPosition !== null) state.after = lastPosition;
      fs.writeFileSync('state.json', `${JSON.stringify({ after: state.after })}\n`);

      if (page.next === null) {
        complete = true;
        break;
      }
      if (totals.pages >= MAX_PAGES) break;
      await sleep(delay(PAGE_DELAY_MS));
    }
  } catch (err) {
    console.error(`Failed: ${err && err.message ? err.message : err}`);
    process.exitCode = 1;
    return;
  }
  const summary = { syncedAt: new Date().toISOString(), ...totals, complete };
  fs.writeFileSync('last-sync.json', `${JSON.stringify(summary, null, 2)}\n`);
  console.log(`Wrote ${totals.written} files from ${totals.pages} pages${complete ? '' : ' (more to come)'}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
