export const MAX_LIST_BYTES = 4 << 20;

const FORMAT = "outpost-recovery-list-1";
const ID = /^[0-9a-f]{64}$/;
const MAX_PATH_BYTES = 4095;
const utf8 = new TextEncoder();

function check(ok) {
  if (!ok) throw new Error("INVALID");
}

function identifier(value) {
  return typeof value === "string" && value.length === 64 && ID.test(value);
}

// Keep one node per component, even for thousands of names sharing deep
// ancestors. An implicit directory can later have one explicit entry.
function pathIndex() {
  const root = new Map();
  let names = 0;
  let directories = 0;
  return (name, kind) => {
    check(++names <= 32768 && !name.includes("\\") && !name.includes("\0"));
    const bytes = utf8.encode(name);
    check(bytes.length <= MAX_PATH_BYTES);
    let start = 0;
    for (let i = 0; i <= bytes.length; i++) {
      if (i === bytes.length || bytes[i] === 47) {
        check(i > start && i - start <= 255);
        start = i + 1;
      }
    }

    let parent = root;
    const parts = name.split("/");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      check(part !== "." && part !== "..");
      const last = i === parts.length - 1;
      const directory = !last || kind === "directory";
      let node = parent.get(part);
      if (!node) {
        if (directory) check(++directories <= 32768);
        node = { explicit: false, children: directory ? new Map() : null };
        parent.set(part, node);
      }
      check(directory === (node.children !== null));
      if (last) {
        check(!node.explicit);
        node.explicit = true;
      }
      parent = node.children;
    }
  };
}

// Parse only the fixed Go encoder grammar. Object keys must occur once, in
// order, and JSON.parse sees only individual bounded string tokens.
function parseList(text, expectedGeneration) {
  let at = 0;
  function take(literal) {
    check(text.startsWith(literal, at));
    at += literal.length;
  }
  function id() {
    take('"');
    const value = text.slice(at, at + 64);
    check(identifier(value));
    at += 64;
    take('"');
    return value;
  }
  function integer() {
    const start = at;
    while (text.charCodeAt(at) >= 48 && text.charCodeAt(at) <= 57) {
      at++;
      check(at - start <= 16);
    }
    const token = text.slice(start, at);
    const value = Number(token);
    check(Number.isSafeInteger(value) && String(value) === token);
    return value;
  }
  function string() {
    const start = at;
    take('"');
    // At most six JSON characters per original UTF-8 byte.
    const end = Math.min(text.length, start + 6 * MAX_PATH_BYTES + 2);
    while (at < end) {
      const char = text[at++];
      if (char === "\\") at++;
      if (char !== '"') continue;
      const token = text.slice(start, at);
      const value = JSON.parse(token);
      check(!/[\ud800-\udfff]/u.test(value));
      const encoded = JSON.stringify(value).replace(
        /[<>&\u2028\u2029]/g,
        (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
      );
      check(encoded === token);
      return value;
    }
    throw new Error("INVALID");
  }

  take('{"format":"' + FORMAT + '","generation":');
  const generation = id();
  check(generation === expectedGeneration);
  take(',"epoch":');
  const epoch = integer();
  take(',"sequence":');
  const sequence = integer();
  take(',"snapshotUnix":');
  const snapshotUnix = integer();
  check(epoch > 0 && sequence > 0 && snapshotUnix > 0);
  const list = { format: FORMAT, generation, epoch, sequence, snapshotUnix };
  if (sequence > 1) {
    take(',"parentCheckpoint":');
    list.parentCheckpoint = id();
    check(list.parentCheckpoint !== generation);
  }
  take(',"entries":[');
  const entries = [];
  const versions = new Set();
  const addPath = pathIndex();
  let previous = "";
  do {
    check(entries.length < 4096);
    if (entries.length) take(",");
    take('{"file":');
    const file = id();
    check(file > previous);
    previous = file;
    take(',"version":');
    const version = id();
    check(!versions.has(version));
    versions.add(version);
    take(',"names":[');
    const names = [];
    do {
      check(names.length < 256);
      if (names.length) take(",");
      names.push(string());
    } while (text[at] === ",");
    take('],"kind":');
    const kind = string();
    take(',"size":');
    const size = integer();
    take("}");
    if (kind === "file") check(size <= 128 * 2 ** 30);
    else if (kind === "directory") check(names.length === 1 && size === 0);
    else check(kind === "symlink" && names.length === 1 && size > 0 && size <= 4095);
    for (const name of names) addPath(name, kind);
    entries.push({ file, version, names, kind, size });
  } while (text[at] === ",");
  take("]}\n");
  check(at === text.length);
  list.entries = entries;
  return list;
}

// The caller supplies independent pins. This checks the exact private list
// bytes and generation only. It cannot verify signatures or payload availability.
export async function readRecoveryList(bytes, expectedGeneration, expectedSHA256) {
  try {
    check(
      bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_LIST_BYTES,
    );
    check(identifier(expectedGeneration) && identifier(expectedSHA256));
    // Hash and parse the same snapshot even if the caller reuses its buffer.
    const raw = new Uint8Array(bytes);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
    const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
    check(hex === expectedSHA256);
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    return parseList(text, expectedGeneration);
  } catch {
    throw new Error("INVALID");
  }
}
