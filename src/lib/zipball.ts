// Pure-JS zip reader for the zipball transport (Phase 24, Option B).
//
// codeload serves the same HEAD tree as a zipball
// (codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}) as it
// does as a tarball. A zip central directory lists every entry with
// its byte offset, so entries can be fetched in contiguous batches
// and each entry decompressed independently - no re-download of
// scanned entries, unlike the tarball, where skipping costs the same
// as scanning (the stream must be gunzipped up to the resume point).
//
// MEASURED TRANSPORT FACTS (2026-12-06, this VM - see the trigger
// notes in scan.ts):
//   - codeload IGNORES Range requests: a Range fetch answers 200
//     with the full body, no Content-Range, no Accept-Ranges header.
//     Every Range call below therefore requires a 206 response and
//     treats anything else as a transport failure, so a host that
//     ignores Range fails closed instead of silently downloading the
//     whole archive per batch.
//   - The linux zipball is served at ~2.2 MB/s (steady across runs),
//     against ~30 MB/s for the tarball, so even with Range the zip
//     path is the slow-but-bounded fallback, never the primary.
//   - Zip entry order matches tarball order exactly (proved on
//     Squ1zM0/TechDirect: same 2,850 entries, same order), local
//     headers carry true sizes (flag bit 3 clear on every entry), and
//     the first entry starts at offset 0 with no prefix - so a batch
//     can be parsed from its local headers alone, and the retained
//     file budget makes the same keep/drop decisions as the tarball
//     path.
//
// No new dependencies: node:zlib (inflate) plus hand-written ZIP
// parsing and CRC32 below. Nothing here touches the network except
// through the fetch implementation passed in (global fetch by
// default); tests pass a local server URL and assert 206 handling.

import { inflateRawSync } from "node:zlib";

/** What went wrong, so the caller can decide honestly: a transport
 *  failure (no 206, short read, network) is resumable - the same
 *  batch can be retried from its cursor. A parse failure (bad
 *  signature, CRC mismatch) or an unsupported feature (data
 *  descriptors, multi-disk, an unknown method) is not going to heal
 *  on retry, so the caller falls back to the tarball path instead of
 *  looping on the same batch forever. */
export type ZipErrorKind = "transport" | "parse" | "unsupported";
export class ZipError extends Error {
  readonly kind: ZipErrorKind;
  constructor(kind: ZipErrorKind, message: string) {
    super(message);
    this.name = "ZipError";
    this.kind = kind;
  }
}

export interface ZipEntry {
  /** Repo-relative path (root prefix stripped), e.g. "src/index.ts". */
  path: string;
  /** Compression method: 0 = stored, 8 = deflate. Anything else is
   *  unsupported and fails the batch honestly. */
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  /** Byte offset of the entry's local header in the archive. */
  localHeaderOffset: number;
  /** CRC32 from the central directory, for the integrity check. */
  crc: number;
}

export interface ZipCentralDirectory {
  entries: ZipEntry[];
  /** Byte offset where the central directory starts - also the end
   *  of the last entry's data, so a batch loop is done when its next
   *  offset reaches this value. */
  endOffset: number;
  /** Total archive bytes (central directory end + EOCD). */
  totalBytes: number;
}

/** One batch of the HEAD stage: this many compressed bytes per
 *  chunk at most. At the measured 2.2 MB/s zipball serve rate that
 *  is ~7 s of download, plus decompress and scan, well under the
 *  60 s function ceiling. Entries are also capped by count (below)
 *  so a batch of thousands of tiny files cannot run away either. */
export const ZIP_BATCH_BYTES = 16_000_000;
/** Most entries scanned in one batch, whatever their size. */
export const ZIP_BATCH_MAX_ENTRIES = 5_000;
/** How long the Range-support probe may take (headers only). */
export const ZIP_RANGE_PROBE_TIMEOUT_MS = 5_000;
/** Bytes of trailing archive searched for the end-of-central-
 *  directory record: the EOCD is 22 bytes plus a comment of at most
 *  64 KiB, so 70,000 covers every archive codeload serves. */
const EOCD_SEARCH_BYTES = 70_000;

const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const ZIP64_EXTRA_TAG = 0x0001;
/** Empty-tree oid, reused as the "no parent" marker in history.ts -
 *  not used here; the zip equivalent is the data-descriptor flag. */
const FLAG_DATA_DESCRIPTOR = 0x08;

// --- CRC32 (table-driven, standard polynomial 0xEDB88320). ---
const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();
export function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// --- End of central directory. ---

interface Eocd {
  totalEntries: number;
  cdSize: number;
  cdOffset: number;
  /** Offset just past the EOCD record (archive end). */
  eocdEnd: number;
}

/** Find and parse the end-of-central-directory record in a trailing
 *  slice of the archive. Handles the ZIP64 EOCD (entry counts past
 *  65,535 - torvalds/linux has ~97k entries, so the 16-bit counts
 *  saturate and only the ZIP64 record tells the truth). Multi-disk
 *  archives are unsupported (codeload serves single-disk zips). */
export function parseEndOfCentralDirectory(tail: Buffer, tailBaseOffset: number): Eocd {
  // The EOCD signature is searched backwards: a comment can carry
  // the same bytes, so the LAST occurrence in the window wins, and
  // the record must end exactly at the archive end (comment length
  // accounts for any trailing bytes).
  let eocdAt = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD_SIG) {
      const commentLen = tail.readUInt16LE(i + 20);
      if (i + 22 + commentLen === tail.length) {
        eocdAt = i;
        break;
      }
    }
  }
  if (eocdAt < 0) throw new ZipError("parse", "end-of-central-directory record not found in the trailing bytes");
  const disk = tail.readUInt16LE(eocdAt + 4);
  const cdDisk = tail.readUInt16LE(eocdAt + 6);
  if (disk !== 0 || cdDisk !== 0) throw new ZipError("unsupported", "multi-disk zip archive (codeload serves single-disk zips)");
  let totalEntries = tail.readUInt16LE(eocdAt + 10);
  let cdSize = tail.readUInt32LE(eocdAt + 12);
  let cdOffset = tail.readUInt32LE(eocdAt + 16);
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    // ZIP64: the locator sits 20 bytes before the EOCD record.
    const locAt = eocdAt - 20;
    if (locAt < 0 || tail.readUInt32LE(locAt) !== ZIP64_EOCD_LOCATOR_SIG) {
      throw new ZipError("parse", "ZIP64 end-of-central-directory locator not found");
    }
    const zip64Offset = Number(tail.readBigUInt64LE(locAt + 8));
    // The ZIP64 EOCD record may sit before the searched window when
    // the archive is huge; the caller fetches the tail window large
    // enough for the EOCD plus its 20-byte locator, and the ZIP64
    // record itself is 56 bytes just before the locator.
    const recAt = zip64Offset - tailBaseOffset;
    if (recAt < 0 || recAt + 56 > tail.length || tail.readUInt32LE(recAt) !== ZIP64_EOCD_SIG) {
      throw new ZipError("parse", "ZIP64 end-of-central-directory record not found in the trailing bytes");
    }
    totalEntries = Number(tail.readBigUInt64LE(recAt + 32));
    cdSize = Number(tail.readBigUInt64LE(recAt + 40));
    cdOffset = Number(tail.readBigUInt64LE(recAt + 48));
  }
  return { totalEntries, cdSize, cdOffset, eocdEnd: tailBaseOffset + eocdAt + 22 + tail.readUInt16LE(eocdAt + 20) };
}

/** Parse the central directory bytes into entries. `rootPrefix` is
 *  the archive's first path segment ("{owner}-{repo}-{sha}/") - it
 *  is stripped exactly like the tarball reader strips it, so the
 *  paths match the tarball path's. Directory entries (trailing "/")
 *  are dropped: they are not files to scan. */
export function parseCentralDirectory(cd: Buffer, totalEntries: number, rootPrefix: string): ZipEntry[] {
  const entries: ZipEntry[] = [];
  let at = 0;
  let records = 0;
  while (at + 46 <= cd.length && records < totalEntries) {
    if (cd.readUInt32LE(at) !== CD_SIG) throw new ZipError("parse", `bad central directory signature at offset ${at}`);
    const flags = cd.readUInt16LE(at + 8);
    const method = cd.readUInt16LE(at + 10);
    const crc = cd.readUInt32LE(at + 16);
    let compressedSize = cd.readUInt32LE(at + 20);
    let uncompressedSize = cd.readUInt32LE(at + 24);
    const nameLen = cd.readUInt16LE(at + 28);
    const extraLen = cd.readUInt16LE(at + 30);
    const commentLen = cd.readUInt16LE(at + 32);
    let localHeaderOffset = cd.readUInt32LE(at + 42);
    const nameStart = at + 46;
    const extraStart = nameStart + nameLen;
    const name = cd.toString("utf8", nameStart, extraStart);
    if (nameLen === 0 || extraStart + extraLen + commentLen > cd.length) {
      throw new ZipError("parse", `central directory entry at offset ${at} runs past the directory end`);
    }
    // ZIP64 extra field (tag 0x0001): 8-byte values in order
    // uncompressed size, compressed size, local header offset, disk
    // start - present only for the fields that saturated to 0xFFFF...
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      let extraAt = extraStart;
      let found = false;
      while (extraAt + 4 <= extraStart + extraLen) {
        const tag = cd.readUInt16LE(extraAt);
        const size = cd.readUInt16LE(extraAt + 2);
        if (tag === ZIP64_EXTRA_TAG) {
          found = true;
          let vAt = extraAt + 4;
          if (uncompressedSize === 0xffffffff) {
            uncompressedSize = Number(cd.readBigUInt64LE(vAt));
            vAt += 8;
          }
          if (compressedSize === 0xffffffff) {
            compressedSize = Number(cd.readBigUInt64LE(vAt));
            vAt += 8;
          }
          if (localHeaderOffset === 0xffffffff) {
            localHeaderOffset = Number(cd.readBigUInt64LE(vAt));
            vAt += 8;
          }
          break;
        }
        extraAt += 4 + size;
      }
      if (!found) throw new ZipError("parse", `ZIP64 extra field missing for entry ${name}`);
    }
    at = extraStart + extraLen + commentLen;
    records++;
    if (name.endsWith("/")) continue; // directory entry, not a file
    if (!name.startsWith(rootPrefix)) throw new ZipError("parse", `entry ${name} does not start with the archive root prefix ${rootPrefix}`);
    if (flags & FLAG_DATA_DESCRIPTOR) {
      throw new ZipError("unsupported", `entry ${name} uses a data descriptor (sizes live after the data, so batches cannot be parsed from local headers)`);
    }
    entries.push({
      path: name.slice(rootPrefix.length),
      method,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      crc,
    });
  }
  if (records !== totalEntries) {
    throw new ZipError("parse", `central directory holds ${records} records but the header promises ${totalEntries}`);
  }
  return entries;
}

/** Root prefix for a codeload zipball: "{owner}-{repo}-{sha}/" is
 *  not known before the first fetch (the sha comes from the scan),
 *  so the directory parser derives it from the first entry's name
 *  instead: the first segment plus "/". Exported for tests. */
export function rootPrefixFromFirstEntry(firstName: string): string {
  const slash = firstName.indexOf("/");
  if (slash < 0) throw new ZipError("parse", `first zip entry ${firstName} has no root prefix segment`);
  return firstName.slice(0, slash + 1);
}

// --- Range fetching (206-or-fail). ---

/** Fetch shape the zip reader needs (global fetch by default;
 *  tests pass a stub or the local server's fetch). */
export type ZipFetchFn = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => Promise<{
  status: number;
  headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}>;

const defaultFetch: ZipFetchFn = (url, init) => fetch(url, init) as unknown as ReturnType<ZipFetchFn>;

function rangeHeader(start: number, endExclusive: number | null): string {
  return endExclusive === null ? `bytes=${start}-` : `bytes=${start}-${endExclusive - 1}`;
}

/** One Range request. The server MUST answer 206 with a matching
 *  Content-Range and exactly the requested bytes: a 200 means the
 *  server ignored the Range (codeload does exactly this) and the
 *  call fails as a transport error without the body being read, so
 *  a batch never silently becomes a full-archive download. An
 *  aborted request (the caller's deadline) is a transport error
 *  too, so the chunk fails honestly with a resumable cursor. */
export async function fetchZipRange(
  zipUrl: string,
  start: number,
  endExclusive: number,
  fetchImpl: ZipFetchFn = defaultFetch,
  signal?: AbortSignal,
): Promise<Buffer> {
  let res: Awaited<ReturnType<ZipFetchFn>>;
  try {
    res = await fetchImpl(zipUrl, { headers: { Range: rangeHeader(start, endExclusive) }, ...(signal ? { signal } : {}), cache: "no-store" } as never);
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new ZipError("transport", `Range request ${rangeHeader(start, endExclusive)} aborted (deadline)`);
    }
    throw new ZipError("transport", `Range request ${rangeHeader(start, endExclusive)} failed (${err instanceof Error ? err.message : "network error"})`);
  }
  if (res.status !== 206) {
    throw new ZipError("transport", `Range request ${rangeHeader(start, endExclusive)} answered ${res.status}, not 206 - the host does not support Range requests`);
  }
  const contentRange = res.headers.get("content-range") ?? "";
  const m = /^bytes (\d+)-(\d+)\/(\d+|\*)$/.exec(contentRange);
  if (!m || Number(m[1]) !== start || Number(m[2]) !== endExclusive - 1) {
    throw new ZipError("transport", `Range request answered with an unexpected Content-Range (${contentRange || "none"})`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length !== endExclusive - start) {
    throw new ZipError("transport", `Range request returned ${buf.length} bytes, expected ${endExclusive - start}`);
  }
  return buf;
}

/** Headers-only probe: does this host honour Range requests at all?
 *  Asks for the last 22 bytes (one EOCD record), reads only the
 *  status, and aborts before the body is consumed - so against a
 *  host that ignores Range (200 + full body) the probe costs one
 *  request and ~0 body bytes. Never throws: any failure is "no". */
export async function probeZipRangeSupport(zipUrl: string, fetchImpl: ZipFetchFn = defaultFetch): Promise<boolean> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ZIP_RANGE_PROBE_TIMEOUT_MS);
  try {
    const res = await fetchImpl(zipUrl, { headers: { Range: "bytes=-22" }, signal: controller.signal, cache: "no-store" } as never);
    return res.status === 206;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

/** Fetch the central directory with trailing Range requests: one
 *  for the EOCD window, one for the directory itself. Returns the
 *  file entries (directories dropped), the byte offset where entry
 *  data ends, and the total archive size. The caller needs the
 *  archive size only to size its trailing window when the archive
 *  is small: a `bytes=-N` request on an archive shorter than N
 *  returns the whole archive with 206, so the EOCD search works
 *  from the returned buffer either way. */
export async function fetchZipCentralDirectory(
  zipUrl: string,
  fetchImpl: ZipFetchFn = defaultFetch,
  signal?: AbortSignal,
): Promise<ZipCentralDirectory> {
  // Trailing window: EOCD (22 + comment) plus room for the ZIP64
  // locator + record (20 + 56) ahead of it. The EOCD window needs
  // the archive size to address, which a suffix Range gives without
  // knowing it: ask for the last EOCD_SEARCH_BYTES and parse from
  // what arrives.
  const suffixRes = await (async () => {
    let res: Awaited<ReturnType<ZipFetchFn>>;
    try {
      res = await fetchImpl(zipUrl, { headers: { Range: `bytes=-${EOCD_SEARCH_BYTES}` }, ...(signal ? { signal } : {}), cache: "no-store" } as never);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new ZipError("transport", "trailing Range request aborted (deadline)");
      }
      throw new ZipError("transport", `trailing Range request failed (${err instanceof Error ? err.message : "network error"})`);
    }
    if (res.status !== 206) {
      throw new ZipError("transport", `trailing Range request answered ${res.status}, not 206 - the host does not support Range requests`);
    }
    const contentRange = res.headers.get("content-range") ?? "";
    const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(contentRange);
    if (!m) throw new ZipError("transport", `trailing Range request answered without a usable Content-Range (${contentRange || "none"})`);
    const buf = Buffer.from(await res.arrayBuffer());
    return { buf, base: Number(m[1]), total: Number(m[3]) };
  })();
  const eocd = parseEndOfCentralDirectory(suffixRes.buf, suffixRes.base);
  if (eocd.eocdEnd !== suffixRes.total) {
    throw new ZipError("parse", `end-of-central-directory ends at ${eocd.eocdEnd} but the archive is ${suffixRes.total} bytes`);
  }
  const cd = await fetchZipRange(zipUrl, eocd.cdOffset, eocd.cdOffset + eocd.cdSize, fetchImpl, signal);
  // The root prefix comes from the first entry's name (the sha in
  // it is the pinned HEAD sha the scan already knows, but the
  // directory is the authority for the bytes on disk).
  const firstName = readFirstEntryName(cd);
  const rootPrefix = rootPrefixFromFirstEntry(firstName);
  const entries = parseCentralDirectory(cd, eocd.totalEntries, rootPrefix);
  return { entries, endOffset: eocd.cdOffset, totalBytes: suffixRes.total };
}

/** Read the first central-directory record's name (to derive the
 *  root prefix) without parsing the whole directory. */
function readFirstEntryName(cd: Buffer): string {
  if (cd.length < 46 || cd.readUInt32LE(0) !== CD_SIG) throw new ZipError("parse", "central directory is empty or corrupt");
  const nameLen = cd.readUInt16LE(28);
  return cd.toString("utf8", 46, 46 + nameLen);
}

// --- Batch parsing (local headers, one entry at a time). ---

export interface ParsedZipEntry {
  /** Repo-relative path (root prefix stripped). */
  path: string;
  /** Decompressed text content. */
  content: string;
  /** Byte offset just past this entry: the next entry's local
   *  header starts here, so it is the resume point when a batch
   *  stops after this entry. */
  nextOffset: number;
}

/** Parse entries sequentially from a batch buffer, yielding each
 *  scannable file's decompressed content. The generator stops
 *  (without yielding) at the first entry whose data is cut by the
 *  buffer end, so the caller resumes from that entry's offset and
 *  no entry is scanned twice or missed. It returns the archive
 *  offset it consumed through: the buffer end when fully consumed,
 *  the cut entry's offset when it stopped early - so a batch that
 *  yielded nothing (only skipped entries, or a cut first entry)
 *  still advances its resume point correctly. Skipped entries
 *  (directory records are absent here - they have no data - plus
 *  skippable paths and traversal attempts) are consumed but not
 *  yielded, and their offsets still advance the resume point.
 *  Throws ZipError (parse/unsupported) on a corrupt or unsupported
 *  entry: the caller falls back to the tarball path rather than
 *  retrying a batch that can never parse.
 *
 *  `isSkippable` is the caller's path filter (isSkippablePath); the
 *  parser itself only knows zip structure. `baseOffset` is the
 *  archive offset of `buf[0]`. */
export function* parseZipBatchEntries(
  buf: Buffer,
  baseOffset: number,
  isSkippable: (relPath: string) => boolean,
): Generator<ParsedZipEntry, number, void> {
  let at = 0;
  while (at < buf.length) {
    if (at + 30 > buf.length) return baseOffset + at; // cut local header: resume here
    if (buf.readUInt32LE(at) !== LOCAL_SIG) {
      throw new ZipError("parse", `bad local file header signature at archive offset ${baseOffset + at}`);
    }
    const flags = buf.readUInt16LE(at + 6);
    const method = buf.readUInt16LE(at + 8);
    const crc = buf.readUInt32LE(at + 14);
    const compressedSize = buf.readUInt32LE(at + 18);
    const uncompressedSize = buf.readUInt32LE(at + 22);
    const nameLen = buf.readUInt16LE(at + 26);
    const extraLen = buf.readUInt16LE(at + 28);
    const entryOffset = baseOffset + at;
    if (flags & FLAG_DATA_DESCRIPTOR) {
      throw new ZipError("unsupported", `entry at offset ${entryOffset} uses a data descriptor (sizes live after the data)`);
    }
    const nameStart = at + 30;
    const dataStart = nameStart + nameLen + extraLen;
    if (dataStart > buf.length) return baseOffset + at; // cut name/extra: resume here
    const name = buf.toString("utf8", nameStart, nameStart + nameLen);
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) return baseOffset + at; // cut data: resume at this entry
    const slash = name.indexOf("/");
    const rel = slash >= 0 ? name.slice(slash + 1) : name;
    const isDir = name.endsWith("/");
    const nextOffset = entryOffset + (dataEnd - at);
    at = dataEnd;
    if (isDir || !rel || rel.startsWith("../") || rel.startsWith("/") || isSkippable(rel)) continue;
    if (method !== 0 && method !== 8) {
      throw new ZipError("unsupported", `entry ${rel} uses compression method ${method} (only stored and deflate are supported)`);
    }
    const raw = buf.subarray(dataStart, dataEnd);
    let content: Buffer;
    if (method === 0) {
      content = Buffer.from(raw);
    } else {
      try {
        content = inflateRawSync(raw);
      } catch {
        throw new ZipError("parse", `entry ${rel} failed to inflate (corrupt deflate data)`);
      }
    }
    if (content.length !== uncompressedSize) {
      throw new ZipError("parse", `entry ${rel} inflated to ${content.length} bytes, expected ${uncompressedSize}`);
    }
    if (crc32(content) !== crc) {
      throw new ZipError("parse", `entry ${rel} failed its CRC32 check (corrupt data)`);
    }
    yield { path: rel, content: content.toString("utf8"), nextOffset };
  }
  return baseOffset + at;
}

/** codeload zipball URL for a branch. */
export function zipballUrl(owner: string, repo: string, branch: string): string {
  return `https://codeload.github.com/${owner}/${repo}/zip/refs/heads/${encodeURIComponent(branch)}`;
}
