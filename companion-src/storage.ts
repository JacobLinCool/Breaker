export type CompanionLocale = "en" | "zh-TW";

export interface DeviceIdentity {
  version: 1;
  displayName: string;
  locale: CompanionLocale;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyText: string;
  paired: boolean;
  contacts: Record<string, { displayName: string; fingerprint: string }>;
  createdAt: number;
}

const DATABASE_NAME = "breaker-companion";
const DATABASE_VERSION = 1;
const STORE_NAME = "device";
const IDENTITY_KEY = "identity";

export async function loadIdentity(): Promise<DeviceIdentity | null> {
  const database = await openDatabase();
  return await new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readonly");
    const request = transaction.objectStore(STORE_NAME).get(IDENTITY_KEY);
    request.addEventListener("success", () => resolve((request.result as DeviceIdentity | undefined) ?? null));
    request.addEventListener("error", () => reject(request.error ?? new Error("identity read failed")));
  });
}

export async function saveIdentity(identity: DeviceIdentity): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readwrite");
    transaction.objectStore(STORE_NAME).put(identity, IDENTITY_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("identity write failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("identity write failed")));
  });
}

export async function deleteIdentity(): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, "readwrite");
    transaction.objectStore(STORE_NAME).delete(IDENTITY_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("identity deletion failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("identity deletion failed")));
  });
}

function openDatabase(): Promise<IDBDatabase> {
  if (!("indexedDB" in globalThis)) return Promise.reject(new Error("indexeddb_unavailable"));
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.addEventListener("upgradeneeded", () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(STORE_NAME)) database.createObjectStore(STORE_NAME);
    });
    request.addEventListener("success", () => resolve(request.result));
    request.addEventListener("error", () => reject(request.error ?? new Error("database open failed")));
    request.addEventListener("blocked", () => reject(new Error("database upgrade blocked")));
  });
}
