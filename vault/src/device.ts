// Keeps the master key on this device, so the same browser opens the memory without the backup code.
// The key is wrapped by a browser key that scripts can use but cannot export. That protects a copied
// browser profile in part. It does not protect against a script running inside the app itself.
const DB = "aroswen", STORE = "key", ROW = "master";

const done = <T>(r: IDBRequest<T>) => new Promise<T>((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });

async function store<T>(mode: IDBTransactionMode, use: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const open = indexedDB.open(DB, 1);
  open.onupgradeneeded = () => open.result.createObjectStore(STORE);
  const db = await done(open);
  try {
    const tx = db.transaction(STORE, mode, { durability: "strict" });
    const finished = new Promise<void>((ok, no) => { tx.oncomplete = () => ok(); tx.onabort = tx.onerror = () => no(tx.error); });
    finished.catch(() => {}); // when the request itself fails, that error is the one to report
    const value = await done(use(tx.objectStore(STORE)));
    await finished;
    return value;
  } finally {
    db.close();
  }
}

/**
 * Refuses when this browser already holds a key, so a second tab can never replace one whose code was not saved.
 * On refusal, call recallKey and use that key. Pass `replace` only after the user confirms it.
 */
export async function rememberKey(master: Uint8Array, replace = false) {
  const wrap = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const box = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrap, new Uint8Array(master));
  try {
    await store("readwrite", (s) => (replace ? s.put({ wrap, iv, box }, ROW) : s.add({ wrap, iv, box }, ROW)));
  } catch (e) {
    throw (e as Error)?.name === "ConstraintError" ? new Error("This browser already holds a key.") : e;
  }
}

export async function recallKey(): Promise<Uint8Array | null> {
  const row = await store("readonly", (s) => s.get(ROW)) as { wrap: CryptoKey; iv: Uint8Array<ArrayBuffer>; box: ArrayBuffer } | undefined;
  return row ? new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: row.iv }, row.wrap, row.box)) : null;
}

export const forgetKey = () => store("readwrite", (s) => s.clear());
