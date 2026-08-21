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

export interface PendingPairingAcceptance {
  invitationToken: string;
  acceptanceToken: string;
}

const DATABASE_NAME = "breaker-companion";
const DATABASE_VERSION = 2;
const DEVICE_STORE = "device";
const PAIRING_STORE = "pairing";
const IDENTITY_KEY = "identity";
const PENDING_PAIRING_KEY = "pending-acceptance";

export async function loadIdentity(): Promise<DeviceIdentity | null> {
  const database = await openDatabase();
  return await new Promise((resolve, reject) => {
    const transaction = database.transaction(DEVICE_STORE, "readonly");
    const request = transaction.objectStore(DEVICE_STORE).get(IDENTITY_KEY);
    request.addEventListener("success", () => resolve((request.result as DeviceIdentity | undefined) ?? null));
    request.addEventListener("error", () => reject(request.error ?? new Error("identity read failed")));
  });
}

export async function saveIdentity(identity: DeviceIdentity): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(DEVICE_STORE, "readwrite");
    transaction.objectStore(DEVICE_STORE).put(identity, IDENTITY_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("identity write failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("identity write failed")));
  });
}

export async function deleteIdentity(): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction([DEVICE_STORE, PAIRING_STORE], "readwrite");
    transaction.objectStore(DEVICE_STORE).delete(IDENTITY_KEY);
    transaction.objectStore(PAIRING_STORE).delete(PENDING_PAIRING_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("identity deletion failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("identity deletion failed")));
  });
}

export async function loadPendingPairing(): Promise<PendingPairingAcceptance | null> {
  const database = await openDatabase();
  return await new Promise((resolve, reject) => {
    const transaction = database.transaction(PAIRING_STORE, "readonly");
    const request = transaction.objectStore(PAIRING_STORE).get(PENDING_PAIRING_KEY);
    request.addEventListener("success", () => resolve((request.result as PendingPairingAcceptance | undefined) ?? null));
    request.addEventListener("error", () => reject(request.error ?? new Error("pending pairing read failed")));
  });
}

export async function savePendingPairing(pairing: PendingPairingAcceptance): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(PAIRING_STORE, "readwrite");
    transaction.objectStore(PAIRING_STORE).put(pairing, PENDING_PAIRING_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("pending pairing write failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("pending pairing write failed")));
  });
}

export async function deletePendingPairing(): Promise<void> {
  const database = await openDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(PAIRING_STORE, "readwrite");
    transaction.objectStore(PAIRING_STORE).delete(PENDING_PAIRING_KEY);
    transaction.addEventListener("complete", () => resolve());
    transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("pending pairing deletion failed")));
    transaction.addEventListener("error", () => reject(transaction.error ?? new Error("pending pairing deletion failed")));
  });
}

function openDatabase(): Promise<IDBDatabase> {
  if (!("indexedDB" in globalThis)) return Promise.reject(new Error("indexeddb_unavailable"));
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.addEventListener("upgradeneeded", () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(DEVICE_STORE)) database.createObjectStore(DEVICE_STORE);
      if (!database.objectStoreNames.contains(PAIRING_STORE)) database.createObjectStore(PAIRING_STORE);
    });
    request.addEventListener("success", () => resolve(request.result));
    request.addEventListener("error", () => reject(request.error ?? new Error("database open failed")));
    request.addEventListener("blocked", () => reject(new Error("database upgrade blocked")));
  });
}
