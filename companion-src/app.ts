import {
  createGrantToken,
  createPairingToken,
  encodeRelayDenyMessage,
  encodeRelayPushMessage,
  encodeRelayReadMessage,
  pairingFingerprint,
  publicKeyText,
  sha256Hex,
  signRelayMessage,
  verifyGrantForRequest,
  verifyPairingToken,
  verifyRelayDenial,
  verifyRequestToken,
} from "../src/protocol";
import type { RequestPayload } from "../src/protocol";
import { deleteIdentity, loadIdentity, saveIdentity } from "./storage";
import type { CompanionLocale, DeviceIdentity } from "./storage";

type Route = "inbox" | "pairing" | "settings";
type DecisionDraft = { requestId: string; kind: "grant" | "deny"; turns: number };
type FocusTarget = "main" | `#${string}`;

interface RelayRequest {
  id: string;
  token: string;
  status: "pending" | "denied" | "granted" | "expired";
  grantToken?: string;
  denial?: { partner: string; signature: string };
}

interface VerifiedInboxItem {
  id: string;
  status: RelayRequest["status"];
  token: string;
  payload: RequestPayload;
}

interface FormControlState {
  value: string;
  checked?: boolean;
  selectionStart?: number | null;
  selectionEnd?: number | null;
}

const COPY = {
  en: {
    documentTitle: "Breaker Companion",
    brandLabel: "Breaker Companion",
    skipToContent: "Skip to content",
    primaryNavigation: "Primary navigation",
    companion: "Companion",
    inbox: "Inbox",
    pairing: "Pairing",
    settings: "Settings",
    welcome: "Decide from wherever you are",
    welcomeBody: "This phone becomes a trusted Breaker partner. Requests are verified here before you grant or decline them.",
    displayName: "Your display name",
    createDevice: "Create this device",
    deviceSecurity: "Your signing key stays non-exportable in this browser. It is never sent to Cloudflare.",
    unsupported: "This browser cannot create the device-local Ed25519 key Breaker requires.",
    unsupportedRecovery: "Update the browser or use a current Safari, Chrome, or Firefox release.",
    loading: "Loading your device…",
    refresh: "Refresh inbox",
    empty: "Nothing needs your decision",
    emptyBody: "New verified requests will appear here. Notifications can bring you back when the app is closed.",
    inboxUnavailable: "Inbox unavailable",
    inboxUnavailableBody: "Connect to the relay, then refresh to load verified requests.",
    offline: "You’re offline. Saved app screens remain available, but decisions require the relay.",
    invalidDropped: "One or more unverified relay items were hidden.",
    pending: "Waiting",
    granted: "Granted",
    denied: "Declined",
    expired: "Expired",
    round: "Round",
    maximum: "Up to",
    turns: "turns",
    expires: "Time remaining",
    privateReason: "They’ll explain privately.",
    unknownRequester: "Unconfirmed requester",
    grant: "Choose grant",
    deny: "Decline",
    reviewGrant: "Review grant",
    reviewDeny: "Review decline",
    grantSummary: (name: string, turns: number) => `Grant ${turns} turn${turns === 1 ? "" : "s"} to ${name}.`,
    denySummary: (name: string) => `Decline this request from ${name}. No additional turns will be authorized.`,
    confirmGrant: "Confirm grant",
    confirmDeny: "Confirm decline",
    back: "Back",
    decisionSent: "Your signed decision was delivered.",
    submitting: "Sending your signed decision…",
    requestChanged: "This request changed while you were deciding. Refresh the inbox before acting.",
    pairingTitle: "Pair this phone while things are calm",
    pairingBody: "Let desktop Breaker scan this short-lived code, then import the desktop person’s code below so names are verified in both directions.",
    newCode: "Create a fresh code",
    creatingCode: "Creating a ten-minute code…",
    qrUnavailable: "QR is unavailable offline. You can still copy or share the signed pairing code.",
    copyCode: "Copy pairing code",
    shareCode: "Share pairing code",
    copied: "Pairing code copied.",
    fingerprint: "Short fingerprint",
    importContact: "Confirm the requester",
    importBody: "Paste the BRPAIR1 code shown by their desktop Breaker. Importing confirms a name; authorization remains a separate desktop decision.",
    pairingCode: "Their BRPAIR1 code",
    inspectCode: "Verify code",
    confirmContact: "Confirm this person",
    contactConfirmed: "Verified contact saved.",
    codeExpired: "This pairing code expired. Ask them to create a fresh one.",
    verifiedName: "Verified name",
    contacts: "Verified people",
    notifications: "Notifications",
    notificationBody: "Notifications contain only a generic request alert. Names, reasons, quota, keys, policy IDs, and signed tokens stay out of the push payload.",
    enableNotifications: "Enable notifications",
    disableNotifications: "Disable notifications",
    notificationsOn: "Notifications are enabled for this device.",
    notificationsOff: "Notifications are not enabled.",
    installFirst: "On iPhone or iPad, add Breaker to the Home Screen first, open it there, then enable notifications.",
    pushUnavailable: "This browser does not support installable Web Push.",
    pushNotConfigured: "The relay operator has not configured Web Push yet.",
    permissionDenied: "Notification permission was not granted. Change it in browser or system settings before retrying.",
    device: "This device",
    resetDevice: "Reset this phone",
    resetWarning: "Resetting removes the device signing key and verified names from this browser. Desktop Breaker must remove this partner separately.",
    reviewReset: "Review reset",
    confirmReset: "Remove device data",
    resetting: "Removing device data…",
    resetError: "Device data was kept. Check the connection and browser storage access, then try again.",
    cancel: "Cancel",
    securityDetails: "Verified security details",
    publicKey: "Device public key",
    keyProtection: "Private key",
    keyProtectionValue: "Non-exportable browser CryptoKey",
    networkError: "The relay could not be reached. Check your connection and try again.",
    genericError: "Breaker could not complete that action. Refresh and try again.",
    retry: "Try again",
    language: "語言：繁體中文",
  },
  "zh-TW": {
    documentTitle: "Breaker 手機夥伴端",
    brandLabel: "Breaker 手機夥伴端",
    skipToContent: "跳到主要內容",
    primaryNavigation: "主要導覽",
    companion: "手機夥伴端",
    inbox: "待處理",
    pairing: "配對",
    settings: "設定",
    welcome: "不論在哪裡，都能安心做決定",
    welcomeBody: "這支手機會成為受信任的 Breaker 夥伴裝置。所有請求都會先在本機驗證，再由你決定核准或拒絕。",
    displayName: "你的顯示名稱",
    createDevice: "建立這支裝置",
    deviceSecurity: "簽章金鑰會以不可匯出的形式留在這個瀏覽器，不會傳送到 Cloudflare。",
    unsupported: "這個瀏覽器無法建立 Breaker 需要的本機 Ed25519 金鑰。",
    unsupportedRecovery: "請更新瀏覽器，或改用目前版本的 Safari、Chrome 或 Firefox。",
    loading: "正在載入裝置……",
    refresh: "重新整理",
    empty: "目前沒有需要你決定的事",
    emptyBody: "新的已驗證請求會出現在這裡；即使 App 關閉，通知也能帶你回來。",
    inboxUnavailable: "目前無法載入待處理請求",
    inboxUnavailableBody: "連上 relay 後重新整理，即可載入並驗證請求。",
    offline: "目前離線。已儲存的 App 畫面仍可使用，但送出決定需要連上 relay。",
    invalidDropped: "已隱藏一筆或多筆無法驗證的 relay 資料。",
    pending: "等待決定",
    granted: "已核准",
    denied: "已拒絕",
    expired: "已逾期",
    round: "輪次",
    maximum: "最多",
    turns: "回合",
    expires: "剩餘時間",
    privateReason: "對方會私下說明。",
    unknownRequester: "尚未確認的請求者",
    grant: "選擇核准數量",
    deny: "拒絕",
    reviewGrant: "檢查核准內容",
    reviewDeny: "檢查拒絕內容",
    grantSummary: (name: string, turns: number) => `核准 ${name} 增加 ${turns} 個回合。`,
    denySummary: (name: string) => `拒絕 ${name} 的這次請求，不會授權任何額外回合。`,
    confirmGrant: "確認核准",
    confirmDeny: "確認拒絕",
    back: "返回",
    decisionSent: "已送出你簽署的決定。",
    submitting: "正在送出你簽署的決定……",
    requestChanged: "你決定期間，這筆請求已經變更。請重新整理後再操作。",
    pairingTitle: "在平靜的時候先完成配對",
    pairingBody: "讓電腦上的 Breaker 掃描這組短效配對碼，再把對方電腦顯示的配對碼匯入下方，雙方名稱才都有驗證。",
    newCode: "產生新的配對碼",
    creatingCode: "正在產生十分鐘配對碼……",
    qrUnavailable: "離線時無法產生 QR；你仍可複製或分享已簽署的配對碼。",
    copyCode: "複製配對碼",
    shareCode: "分享配對碼",
    copied: "已複製配對碼。",
    fingerprint: "短指紋",
    importContact: "確認請求者",
    importBody: "貼上對方電腦 Breaker 顯示的 BRPAIR1 配對碼。匯入只確認姓名；是否授權仍由電腦端另外決定。",
    pairingCode: "對方的 BRPAIR1 配對碼",
    inspectCode: "驗證配對碼",
    confirmContact: "確認這個人",
    contactConfirmed: "已儲存驗證過的聯絡人。",
    codeExpired: "這組配對碼已失效，請對方重新產生。",
    verifiedName: "已驗證姓名",
    contacts: "已驗證的人",
    notifications: "通知",
    notificationBody: "通知只包含一般性的請求提醒；姓名、理由、額度、金鑰、政策 ID 與簽署 token 都不會放進 Push 內容。",
    enableNotifications: "啟用通知",
    disableNotifications: "關閉通知",
    notificationsOn: "這支裝置已啟用通知。",
    notificationsOff: "目前尚未啟用通知。",
    installFirst: "在 iPhone 或 iPad 上，請先把 Breaker 加到主畫面，從主畫面開啟後再啟用通知。",
    pushUnavailable: "這個瀏覽器不支援可安裝的 Web Push。",
    pushNotConfigured: "Relay 管理者尚未設定 Web Push。",
    permissionDenied: "沒有取得通知權限。請先在瀏覽器或系統設定中允許，再重新嘗試。",
    device: "這支裝置",
    resetDevice: "重設這支手機",
    resetWarning: "重設會刪除這個瀏覽器內的裝置簽章金鑰與已驗證姓名；電腦上的 Breaker 仍需另外移除這位夥伴。",
    reviewReset: "檢查重設內容",
    confirmReset: "移除裝置資料",
    resetting: "正在移除裝置資料……",
    resetError: "裝置資料仍完整保留。請檢查網路與瀏覽器儲存空間權限後再試一次。",
    cancel: "取消",
    securityDetails: "已驗證的安全細節",
    publicKey: "裝置公鑰",
    keyProtection: "私鑰",
    keyProtectionValue: "不可匯出的瀏覽器 CryptoKey",
    networkError: "目前無法連上 relay，請檢查網路後再試一次。",
    genericError: "Breaker 無法完成這個操作，請重新整理後再試一次。",
    retry: "再試一次",
    language: "Language: English",
  },
} as const;

let identity: DeviceIdentity | null = null;
let route: Route = "inbox";
let locale: CompanionLocale = browserLocale();
let inbox: VerifiedInboxItem[] | null = null;
let inboxLoadFailed = false;
let hiddenInvalidItems = 0;
let pairingToken = "";
let pairingQrUrl = "";
let pairingCandidate: Awaited<ReturnType<typeof verifyPairingToken>> | null = null;
let decisionDraft: DecisionDraft | null = null;
let busyRequestId = "";
let notice = "";
let errorCode = "";
let resetReview = false;
let resetBusy = false;
let contactCodeDraft = "";
let deferredFocusKey = "";

const main = requiredElement("main");
const navigation = requiredElement("navigation");
const liveRegion = requiredElement("live-region");
const languageButton = requiredElement("language-button") as HTMLButtonElement;
const skipLink = requiredElement("skip-link") as HTMLAnchorElement;
const brandLink = requiredElement("brand-link") as HTMLAnchorElement;

function browserLocale(): CompanionLocale {
  return navigator.language.toLowerCase().startsWith("zh") ? "zh-TW" : "en";
}

function t<Key extends keyof (typeof COPY)["en"]>(key: Key): (typeof COPY)["en"][Key] {
  return COPY[locale][key] as (typeof COPY)["en"][Key];
}

function text<Key extends keyof (typeof COPY)["en"]>(key: Key): string {
  const value = t(key);
  return typeof value === "string" ? value : key;
}

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attributes: Record<string, string | boolean | number | null | undefined> = {},
  ...children: Array<Node | string | null | undefined | false>
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "class") element.className = String(value);
    else if (name === "text") element.textContent = String(value);
    else if (name === "checked" || name === "disabled" || name === "required") (element as unknown as Record<string, boolean>)[name] = Boolean(value);
    else element.setAttribute(name, String(value));
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    element.append(child instanceof Node ? child : document.createTextNode(child));
  }
  return element;
}

function button(
  label: string,
  action: () => void | Promise<void>,
  style = "primary",
  disabled = false,
  focusKey = "",
): HTMLButtonElement {
  const element = h("button", { class: `button ${style}`, type: "button", text: label, disabled });
  if (focusKey) element.dataset.focusKey = focusKey;
  element.addEventListener("click", () => void action());
  return element;
}

function render(focusTarget?: FocusTarget): void {
  const activeElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const previousFocusKey = activeElement?.dataset.focusKey;
  const previousFocusId = activeElement?.id;
  const formState = captureFormState();
  document.documentElement.lang = locale;
  document.title = text("documentTitle");
  skipLink.textContent = text("skipToContent");
  brandLink.setAttribute("aria-label", text("brandLabel"));
  navigation.setAttribute("aria-label", text("primaryNavigation"));
  languageButton.textContent = text("language");
  languageButton.hidden = !identity;
  renderNavigation();
  if (!identity) renderOnboarding();
  else if (route === "pairing") renderPairing();
  else if (route === "settings") renderSettings();
  else renderInbox();
  restoreFormState(formState);
  const focus = focusTarget === "main"
    ? main
    : focusTarget
      ? document.getElementById(focusTarget.slice(1))
      : previousFocusKey
        ? [...document.querySelectorAll<HTMLElement>("[data-focus-key]")]
          .find((element) => element.dataset.focusKey === previousFocusKey) ?? null
        : previousFocusId
          ? document.getElementById(previousFocusId)
          : null;
  if (focus) {
    focus.focus({ preventScroll: true });
    deferredFocusKey = "";
  } else {
    deferredFocusKey = !focusTarget && previousFocusKey ? previousFocusKey : "";
  }
}

function captureFormState(): Map<string, FormControlState> {
  const state = new Map<string, FormControlState>();
  for (const control of main.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("input[id], textarea[id], select[id]")) {
    state.set(control.id, {
      value: control.value,
      ...(control instanceof HTMLInputElement ? { checked: control.checked } : {}),
      ...(control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement
        ? { selectionStart: control.selectionStart, selectionEnd: control.selectionEnd }
        : {}),
    });
  }
  return state;
}

function restoreFormState(state: Map<string, FormControlState>): void {
  for (const [id, saved] of state) {
    const control = document.getElementById(id);
    if (!(control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement || control instanceof HTMLSelectElement)) continue;
    control.value = saved.value;
    if (control instanceof HTMLInputElement && saved.checked !== undefined) control.checked = saved.checked;
    if ((control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement) && saved.selectionStart !== undefined) {
      control.setSelectionRange(saved.selectionStart ?? 0, saved.selectionEnd ?? saved.selectionStart ?? 0);
    }
  }
}

function restoreDeferredFocus(): void {
  if (!deferredFocusKey) return;
  const target = [...document.querySelectorAll<HTMLElement>("[data-focus-key]")]
    .find((element) => element.dataset.focusKey === deferredFocusKey);
  (target ?? document.getElementById("notification-panel"))?.focus({ preventScroll: true });
  deferredFocusKey = "";
}

function renderNavigation(): void {
  navigation.replaceChildren();
  navigation.hidden = !identity;
  if (!identity) return;
  const entries: Array<[Route, string, string]> = [
    ["inbox", text("inbox"), inboxIcon()],
    ["pairing", text("pairing"), pairingIcon()],
    ["settings", text("settings"), settingsIcon()],
  ];
  for (const [target, label, icon] of entries) {
    const item = h("button", {
      type: "button",
      class: "nav-button",
      "aria-current": route === target ? "page" : null,
      "aria-label": label,
    });
    item.dataset.focusKey = `nav-${target}`;
    const iconHolder = h("span", { class: "nav-icon", "aria-hidden": "true" });
    iconHolder.append(svgIcon(icon));
    item.append(iconHolder, h("span", { text: label }));
    item.addEventListener("click", () => navigate(target));
    navigation.append(item);
  }
}

function navigate(target: Route): void {
  route = target;
  location.hash = target;
  notice = "";
  errorCode = "";
  decisionDraft = null;
  window.scrollTo({ top: 0, behavior: "auto" });
  render("main");
  if (target === "inbox" && inbox === null) void refreshInbox();
  if (target === "pairing" && !pairingToken) void refreshPairingCode();
}

function renderOnboarding(): void {
  const form = h("form", { class: "onboarding panel panel-raised" });
  const name = h("input", { id: "display-name", maxlength: 96, autocomplete: "name", required: true });
  form.append(
    h("div", { class: "brand-lockup" }, h("span", { class: "brand-mark", text: "B", "aria-hidden": "true" }), h("span", { text: "Breaker" })),
    h("h1", { text: text("welcome") }),
    h("p", { class: "lead", text: text("welcomeBody") }),
    field(text("displayName"), name),
    h("p", { class: "security-note", text: text("deviceSecurity") }),
    h("div", { class: "action-row" }, h("button", { class: "button primary", type: "submit", text: text("createDevice") })),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void createDevice(name.value.trim(), form.querySelector("button") as HTMLButtonElement);
  });
  main.replaceChildren(form);
}

async function createDevice(displayName: string, submit: HTMLButtonElement): Promise<void> {
  submit.disabled = true;
  clearMessages();
  try {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const keyText = await publicKeyText(pair.publicKey);
    identity = {
      version: 1,
      displayName,
      locale,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      publicKeyText: keyText,
      paired: false,
      contacts: {},
      createdAt: Date.now(),
    };
    await saveIdentity(identity);
    route = "pairing";
    render("main");
    await refreshPairingCode();
  } catch (error) {
    console.error("device creation failed", error);
    errorCode = "unsupported";
    renderOnboardingError();
  } finally {
    submit.disabled = false;
  }
}

function renderOnboardingError(): void {
  const alert = h("div", { class: "notice error", role: "alert" }, h("strong", { text: text("unsupported") }), h("p", { text: text("unsupportedRecovery") }));
  main.prepend(alert);
}

function renderInbox(): void {
  const header = pageHeader(text("inbox"), button(text("refresh"), refreshInbox, "secondary", false, "refresh-inbox"));
  const body = h("div", { class: "stack" });
  appendMessages(body);
  if (!navigator.onLine) body.append(h("div", { class: "notice", role: "status", text: text("offline") }));
  if (hiddenInvalidItems > 0) body.append(h("div", { class: "notice error", role: "alert", text: text("invalidDropped") }));
  if (inbox === null && inboxLoadFailed) body.append(unavailableInboxState());
  else if (inbox === null) body.append(skeleton());
  else if (inbox.length === 0) body.append(emptyState());
  else for (const item of inbox) body.append(requestCard(item));
  main.replaceChildren(header, body);
}

async function refreshInbox(options: { preserveMessages?: boolean; focusTarget?: FocusTarget } = {}): Promise<void> {
  if (!identity) return;
  if (!options.preserveMessages) clearMessages();
  if (!navigator.onLine) {
    inboxLoadFailed = inbox === null;
    render(options.focusTarget);
    return;
  }
  if (inbox === null) render(options.focusTarget);
  try {
    const timestamp = String(Math.floor(Date.now() / 1000));
    const message = encodeRelayReadMessage("INBOX", identity.publicKeyText, timestamp);
    const signature = await signRelayMessage(identity.privateKey, message);
    const response = await fetch(`/api/inbox?partner=${encodeURIComponent(identity.publicKeyText)}`, {
      headers: { "X-Breaker-Timestamp": timestamp, "X-Breaker-Signature": signature },
    });
    if (!response.ok) throw new Error(`relay_${response.status}`);
    const data = (await response.json()) as { requests?: unknown };
    if (!Array.isArray(data.requests)) throw new Error("relay_shape");
    const verified: VerifiedInboxItem[] = [];
    hiddenInvalidItems = 0;
    for (const raw of data.requests) {
      try {
        if (!raw || typeof raw !== "object") throw new Error("invalid envelope");
        const envelope = raw as Partial<RelayRequest>;
        if (typeof envelope.token !== "string" || typeof envelope.id !== "string" || typeof envelope.status !== "string") throw new Error("invalid envelope");
        const decoded = await verifyRequestToken(envelope.token);
        if (decoded.payload.partner !== identity.publicKeyText || decoded.payload.request_id !== envelope.id) throw new Error("wrong partner");
        const status = await verifiedEnvelopeStatus(envelope, decoded.payload);
        verified.push({ id: envelope.id, token: envelope.token, status, payload: decoded.payload });
      } catch {
        hiddenInvalidItems += 1;
      }
    }
    inbox = verified;
    inboxLoadFailed = false;
    await updateBadge(verified.filter((item) => actionable(item)).length);
  } catch {
    errorCode = "networkError";
    inboxLoadFailed = inbox === null;
  }
  render(options.focusTarget);
}

async function verifiedEnvelopeStatus(
  envelope: Partial<RelayRequest>,
  request: RequestPayload,
): Promise<RelayRequest["status"]> {
  const hasGrant = typeof envelope.grantToken === "string";
  const denial = envelope.denial;
  const hasDenial = Boolean(denial && typeof denial.partner === "string" && typeof denial.signature === "string");
  if (hasGrant && hasDenial) throw new Error("conflicting decision proofs");
  if (hasGrant) {
    await verifyGrantForRequest(envelope.grantToken!, request);
    return "granted";
  }
  if (hasDenial) {
    await verifyRelayDenial(request, denial!.partner, denial!.signature);
    return "denied";
  }
  if (envelope.status === "granted" || envelope.status === "denied") {
    throw new Error("decision proof is missing");
  }
  if (envelope.status !== "pending" && envelope.status !== "expired") {
    throw new Error("unknown relay status");
  }
  return "pending";
}

function requestCard(item: VerifiedInboxItem): HTMLElement {
  const now = Math.floor(Date.now() / 1000);
  const status = now >= item.payload.expires_at ? "expired" : item.status;
  const name = identity?.contacts[item.payload.requester]?.displayName ?? text("unknownRequester");
  const busy = busyRequestId === item.id;
  const card = h("article", { id: `request-${item.id}`, class: "request panel", tabindex: "-1", "data-request-id": item.id, "aria-busy": busy ? "true" : "false" });
  card.append(
    h("div", { class: "request-heading" },
      h("div", {}, h("h2", { text: name }), h("p", { class: "request-round", text: `${text("round")} ${item.payload.grant_index + 1}` })),
      h("span", { class: `status ${status}`, text: text(status) }),
    ),
    h("p", { class: "reason", dir: "auto", text: item.payload.reason || text("privateReason") }),
    h("dl", { class: "facts" },
      fact(text("maximum"), `${item.payload.max_turns} ${text("turns")}`),
      fact(text("expires"), remaining(item.payload.expires_at)),
    ),
  );
  const draft = decisionDraft?.requestId === item.id ? decisionDraft : null;
  if (draft) card.append(decisionReview(item, name, draft));
  else if (status === "pending") card.append(decisionControls(item));
  card.append(securityDetails(item));
  return card;
}

function decisionControls(item: VerifiedInboxItem): HTMLElement {
  const busy = busyRequestId === item.id;
  const disabled = busy || !navigator.onLine;
  const select = h("select", { id: `grant-turns-${item.id}`, "aria-label": text("grant"), disabled });
  for (let turns = 1; turns <= item.payload.max_turns; turns += 1) select.append(h("option", { value: turns, text: `${turns} ${text("turns")}` }));
  select.value = String(item.payload.max_turns);
  return h("div", { class: "decision-controls" },
    h("div", { class: "grant-select" }, select, button(text("reviewGrant"), () => {
      decisionDraft = { requestId: item.id, kind: "grant", turns: Number(select.value) };
      render(`#decision-review-${item.id}`);
    }, "primary", disabled, `review-grant-${item.id}`)),
    button(text("reviewDeny"), () => {
      decisionDraft = { requestId: item.id, kind: "deny", turns: 0 };
      render(`#decision-review-${item.id}`);
    }, "danger", disabled, `review-deny-${item.id}`),
  );
}

function decisionReview(item: VerifiedInboxItem, name: string, draft: DecisionDraft): HTMLElement {
  const busy = busyRequestId === item.id;
  const disabled = busy || !navigator.onLine;
  const summary = draft.kind === "grant" ? t("grantSummary")(name, draft.turns) : t("denySummary")(name);
  return h("section", { id: `decision-review-${item.id}`, class: "decision-review", tabindex: "-1", "aria-label": draft.kind === "grant" ? text("reviewGrant") : text("reviewDeny"), "aria-busy": busy ? "true" : "false" },
    h("h3", { text: draft.kind === "grant" ? text("reviewGrant") : text("reviewDeny") }),
    h("p", { text: summary }),
    busy ? h("p", { role: "status", text: text("submitting") }) : null,
    h("div", { class: "action-row" },
      button(text("back"), () => { decisionDraft = null; render(`#request-${item.id}`); }, "quiet", busy, `decision-back-${item.id}`),
      button(draft.kind === "grant" ? text("confirmGrant") : text("confirmDeny"), () => submitDecision(item, draft), draft.kind === "grant" ? "primary" : "danger", disabled, `decision-confirm-${item.id}`),
    ),
  );
}

async function submitDecision(item: VerifiedInboxItem, draft: DecisionDraft): Promise<void> {
  if (!identity || busyRequestId) return;
  if (!navigator.onLine) {
    errorCode = "networkError";
    render("#action-error");
    return;
  }
  busyRequestId = item.id;
  clearMessages();
  announce(text("submitting"));
  render(`#decision-review-${item.id}`);
  try {
    const now = Math.floor(Date.now() / 1000);
    let response: Response;
    if (draft.kind === "grant") {
      const token = await createGrantToken(item.payload, identity.publicKeyText, identity.privateKey, draft.turns, now);
      response = await jsonFetch(`/api/requests/${encodeURIComponent(item.id)}/grant`, "POST", { token });
    } else {
      const signature = await signRelayMessage(identity.privateKey, encodeRelayDenyMessage(item.id));
      response = await jsonFetch(`/api/requests/${encodeURIComponent(item.id)}/deny`, "POST", { partner: identity.publicKeyText, signature });
    }
    if (response.status === 409 || response.status === 410) throw new Error("requestChanged");
    if (!response.ok) throw new Error(`relay_${response.status}`);
    notice = text("decisionSent");
    decisionDraft = null;
    inbox = null;
    announce(notice);
    await refreshInbox({ preserveMessages: true, focusTarget: `#request-${item.id}` });
  } catch (error) {
    errorCode = error instanceof Error && error.message === "requestChanged" ? "requestChanged" : "networkError";
    announce(text(errorCode === "requestChanged" ? "requestChanged" : "networkError"));
  } finally {
    busyRequestId = "";
    render(decisionDraft ? `#decision-review-${item.id}` : `#request-${item.id}`);
  }
}

function renderPairing(): void {
  const body = h("div", { class: "stack" });
  appendMessages(body);
  if (!navigator.onLine) body.append(h("div", { class: "notice", role: "status", text: text("offline") }));
  const own = h("section", { id: "pairing-panel", class: "panel pairing-panel", tabindex: "-1" },
    h("h2", { text: text("pairingTitle") }),
    h("p", { class: "lead", text: text("pairingBody") }),
  );
  if (!pairingToken) own.append(skeleton(text("creatingCode")));
  else {
    const qr = pairingQrUrl
      ? h("img", { class: "pairing-qr", src: pairingQrUrl, alt: "" })
      : h("div", { class: "pairing-qr pairing-qr-fallback", role: "status", text: text("qrUnavailable") });
    own.append(
      h("div", { class: "pairing-grid" }, qr, h("div", { class: "stack-tight" },
        h("span", { class: "label", text: text("fingerprint") }),
        h("strong", { class: "fingerprint", text: identity ? "…" : "" }),
        h("code", { class: "pairing-code", text: pairingToken }),
        h("div", { class: "action-row" },
          button(text("copyCode"), copyPairingCode, "secondary", false, "copy-pairing-code"),
          ...(canShare() ? [button(text("shareCode"), sharePairingCode, "quiet", false, "share-pairing-code")] : []),
        ),
        button(text("newCode"), () => refreshPairingCode(true), "quiet", false, "new-pairing-code"),
      )),
    );
    void fillFingerprint(own);
  }
  const importPanel = contactImportPanel();
  const contacts = contactsPanel();
  body.append(own, importPanel, contacts);
  main.replaceChildren(pageHeader(text("pairing")), body);
}

async function fillFingerprint(container: HTMLElement): Promise<void> {
  if (!identity) return;
  const element = container.querySelector(".fingerprint");
  if (element) element.textContent = await pairingFingerprint(identity.publicKeyText);
}

async function refreshPairingCode(focusPanel = false): Promise<void> {
  if (!identity) return;
  clearMessages();
  pairingToken = "";
  if (pairingQrUrl) URL.revokeObjectURL(pairingQrUrl);
  pairingQrUrl = "";
  render(focusPanel ? "#pairing-panel" : undefined);
  try {
    const now = Math.floor(Date.now() / 1000);
    pairingToken = await createPairingToken(identity.publicKeyText, identity.privateKey, identity.displayName, now);
    if (!navigator.onLine) {
      render(focusPanel ? "#pairing-panel" : undefined);
      return;
    }
    const response = await jsonFetch("/api/companion/pairing-qr", "POST", { token: pairingToken });
    if (!response.ok) throw new Error("qr failed");
    pairingQrUrl = URL.createObjectURL(await response.blob());
  } catch {
    errorCode = "networkError";
  }
  render(focusPanel ? "#pairing-panel" : undefined);
}

function contactImportPanel(): HTMLElement {
  const panel = h("section", { id: "contact-import-panel", class: "panel", tabindex: "-1" }, h("h2", { text: text("importContact") }), h("p", { text: text("importBody") }));
  if (pairingCandidate) {
    const candidate = pairingCandidate.payload;
    const details = h("div", { id: "pairing-candidate", class: "candidate", tabindex: "-1" },
      h("span", { class: "label", text: text("verifiedName") }),
      h("strong", { text: candidate.display_name }),
      h("span", { class: "fingerprint", text: "…" }),
      h("div", { class: "action-row" },
        button(text("back"), () => { pairingCandidate = null; render("#contact-code"); }, "quiet", false, "contact-back"),
        button(text("confirmContact"), confirmContact, "primary", false, "contact-confirm"),
      ),
    );
    panel.append(details);
    void pairingFingerprint(candidate.public_key).then((value) => { const target = details.querySelector(".fingerprint"); if (target) target.textContent = value; });
    return panel;
  }
  const textarea = h("textarea", { id: "contact-code", required: true, spellcheck: "false", autocomplete: "off" });
  textarea.value = contactCodeDraft;
  const inspectButton = h("button", { class: "button primary", type: "submit", text: text("inspectCode") });
  inspectButton.dataset.focusKey = "contact-inspect";
  const form = h("form", { class: "stack-tight" }, field(text("pairingCode"), textarea), h("div", { class: "action-row" }, inspectButton));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    contactCodeDraft = textarea.value;
    void inspectContactCode(textarea.value.trim());
  });
  panel.append(form);
  return panel;
}

async function inspectContactCode(token: string): Promise<void> {
  clearMessages();
  try {
    const decoded = await verifyPairingToken(token);
    const now = Math.floor(Date.now() / 1000);
    if (now < decoded.payload.issued_at || now >= decoded.payload.expires_at) throw new Error("codeExpired");
    pairingCandidate = decoded;
  } catch (error) {
    errorCode = error instanceof Error && error.message === "codeExpired" ? "codeExpired" : "genericError";
  }
  render(pairingCandidate ? "#pairing-candidate" : "#action-error");
}

async function confirmContact(): Promise<void> {
  if (!identity || !pairingCandidate) return;
  const candidate = pairingCandidate.payload;
  try {
    const updatedIdentity: DeviceIdentity = {
      ...identity,
      paired: true,
      contacts: {
        ...identity.contacts,
        [candidate.public_key]: {
          displayName: candidate.display_name,
          fingerprint: await pairingFingerprint(candidate.public_key),
        },
      },
    };
    await saveIdentity(updatedIdentity);
    identity = updatedIdentity;
    pairingCandidate = null;
    contactCodeDraft = "";
    notice = text("contactConfirmed");
    announce(notice);
    render("#action-notice");
  } catch {
    errorCode = "genericError";
    render("#action-error");
  }
}

function contactsPanel(): HTMLElement {
  const panel = h("section", { class: "panel" }, h("h2", { text: text("contacts") }));
  const contacts = identity ? Object.entries(identity.contacts) : [];
  if (contacts.length === 0) panel.append(h("p", { class: "muted", text: text("unknownRequester") }));
  else {
    const list = h("ul", { class: "contact-list" });
    for (const [key, contact] of contacts) {
      list.append(h("li", {},
        h("strong", { text: contact.displayName }),
        h("span", { class: "fingerprint small", text: contact.fingerprint }),
        h("details", { class: "contact-security" },
          h("summary", { text: text("securityDetails") }),
          h("code", { text: key }),
        ),
      ));
    }
    panel.append(list);
  }
  return panel;
}

function renderSettings(): void {
  const body = h("div", { class: "stack" });
  appendMessages(body);
  body.append(notificationPanel(), devicePanel());
  main.replaceChildren(pageHeader(text("settings")), body);
  void updateNotificationPanel();
}

function notificationPanel(): HTMLElement {
  return h("section", { class: "panel", id: "notification-panel", tabindex: "-1", "aria-busy": "true" }, skeleton());
}

async function updateNotificationPanel(): Promise<void> {
  const panel = document.querySelector<HTMLElement>("#notification-panel");
  if (!panel) return;
  panel.setAttribute("aria-busy", "false");
  panel.replaceChildren(h("h2", { text: text("notifications") }), h("p", { text: text("notificationBody") }));
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
    panel.append(h("div", { class: "notice", text: text("pushUnavailable") }));
    restoreDeferredFocus();
    return;
  }
  if (isIos() && !isStandalone()) {
    panel.append(h("div", { class: "notice", text: text("installFirst") }));
    restoreDeferredFocus();
    return;
  }
  if (!navigator.onLine) {
    panel.append(h("div", { class: "notice", text: text("offline") }));
    restoreDeferredFocus();
    return;
  }
  try {
    const config = await fetchJson<{ pushConfigured: boolean; vapidPublicKey: string | null }>("/api/companion/config");
    if (!config.pushConfigured || !config.vapidPublicKey) {
      panel.append(h("div", { class: "notice", text: text("pushNotConfigured") }));
      restoreDeferredFocus();
      return;
    }
    const registration = await serviceWorkerRegistration();
    const subscription = await registration.pushManager.getSubscription();
    panel.append(
      h("p", { class: `notification-state ${subscription ? "on" : "off"}`, text: subscription ? text("notificationsOn") : text("notificationsOff") }),
      subscription
        ? button(text("disableNotifications"), disableNotifications, "quiet", false, "notifications-disable")
        : button(text("enableNotifications"), () => enableNotifications(config.vapidPublicKey!), "primary", false, "notifications-enable"),
    );
    restoreDeferredFocus();
  } catch {
    panel.append(h("div", { class: "notice error", text: text("networkError") }));
    restoreDeferredFocus();
  }
}

async function enableNotifications(vapidPublicKey: string): Promise<void> {
  if (!identity) return;
  clearMessages();
  if (!navigator.onLine) {
    errorCode = "networkError";
    render("#action-error");
    return;
  }
  try {
    const permission = await Notification.requestPermission();
    if (permission !== "granted") throw new Error("permissionDenied");
    const registration = await serviceWorkerRegistration();
    const subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: base64UrlBytes(vapidPublicKey),
    });
    const json = subscription.toJSON();
    if (!json.endpoint || !json.keys?.p256dh || !json.keys.auth) throw new Error("subscription shape");
    const timestamp = String(Math.floor(Date.now() / 1000));
    const endpointHash = await sha256Hex(json.endpoint);
    const signature = await signRelayMessage(identity.privateKey, encodeRelayPushMessage("SUBSCRIBE", identity.publicKeyText, endpointHash, timestamp));
    const response = await jsonFetch("/api/push/subscriptions", "POST", {
      partner: identity.publicKeyText,
      timestamp,
      signature,
      subscription: { endpoint: json.endpoint, expirationTime: json.expirationTime ?? null, keys: json.keys },
    });
    if (!response.ok) throw new Error(`relay_${response.status}`);
    notice = text("notificationsOn");
    announce(notice);
  } catch (error) {
    errorCode = error instanceof Error && error.message === "permissionDenied" ? "permissionDenied" : "networkError";
  }
  render(errorCode ? "#action-error" : "#action-notice");
}

async function disableNotifications(): Promise<void> {
  if (!identity) return;
  clearMessages();
  if (!navigator.onLine) {
    errorCode = "networkError";
    render("#action-error");
    return;
  }
  try {
    const registration = await serviceWorkerRegistration();
    const subscription = await registration.pushManager.getSubscription();
    if (subscription) await removeServerSubscription(subscription, identity);
    await subscription?.unsubscribe();
    notice = text("notificationsOff");
    announce(notice);
  } catch {
    errorCode = "networkError";
  }
  render(errorCode ? "#action-error" : "#action-notice");
}

async function removeServerSubscription(subscription: PushSubscription, device: DeviceIdentity): Promise<void> {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const endpointHash = await sha256Hex(subscription.endpoint);
  const signature = await signRelayMessage(device.privateKey, encodeRelayPushMessage("UNSUBSCRIBE", device.publicKeyText, endpointHash, timestamp));
  const response = await jsonFetch("/api/push/subscriptions", "DELETE", { partner: device.publicKeyText, endpoint: subscription.endpoint, timestamp, signature });
  if (!response.ok) throw new Error(`relay_${response.status}`);
}

function devicePanel(): HTMLElement {
  const panel = h("section", { id: "device-panel", class: "panel", tabindex: "-1", "aria-busy": resetBusy ? "true" : "false" }, h("h2", { text: text("device") }));
  if (resetReview) {
    panel.append(
      h("div", { class: "notice error", text: text("resetWarning") }),
      ...(resetBusy ? [h("p", { role: "status", text: text("resetting") })] : []),
      h("div", { class: "action-row" },
        button(text("cancel"), () => { resetReview = false; render("#device-panel"); }, "quiet", resetBusy, "reset-cancel"),
        button(text("confirmReset"), resetDevice, "danger", resetBusy, "reset-confirm"),
      ),
    );
  } else panel.append(button(text("reviewReset"), () => { resetReview = true; render("#device-panel"); }, "danger", false, "reset-review"));
  if (identity) panel.append(h("details", {}, h("summary", { text: text("securityDetails") }), h("dl", { class: "security-list" }, fact(text("publicKey"), identity.publicKeyText), fact(text("keyProtection"), text("keyProtectionValue")))));
  return panel;
}

async function resetDevice(): Promise<void> {
  if (!identity || resetBusy) return;
  const oldIdentity = identity;
  resetBusy = true;
  clearMessages();
  announce(text("resetting"));
  render("#device-panel");
  try {
    const registration = await serviceWorkerRegistration(false);
    const subscription = await registration?.pushManager.getSubscription();
    if (subscription) {
      if (!navigator.onLine) throw new Error("offline");
      await removeServerSubscription(subscription, oldIdentity);
      if (!await subscription.unsubscribe()) throw new Error("push unsubscribe failed");
    }
    await deleteIdentity();
    identity = null;
    inbox = null;
    inboxLoadFailed = false;
    pairingToken = "";
    resetReview = false;
  } catch {
    errorCode = "resetError";
    announce(text("resetError"));
  } finally {
    resetBusy = false;
    render(identity ? "#action-error" : "main");
  }
}

function pageHeader(title: string, action?: HTMLElement): HTMLElement {
  return h("header", { class: "page-header" }, h("h1", { text: title }), action ?? null);
}

function field(label: string, control: HTMLElement): HTMLElement {
  const id = control.id || `field-${Math.random().toString(36).slice(2)}`;
  control.id = id;
  return h("div", { class: "field" }, h("label", { for: id, text: label }), control);
}

function fact(label: string, value: string): HTMLElement {
  return h("div", {}, h("dt", { text: label }), h("dd", { text: value }));
}

function securityDetails(item: VerifiedInboxItem): HTMLElement {
  return h("details", {}, h("summary", { text: text("securityDetails") }), h("dl", { class: "security-list" },
    fact("Request ID", item.payload.request_id),
    fact("Requester", item.payload.requester),
    fact("Policy ID", item.payload.policy_id),
  ));
}

function emptyState(): HTMLElement {
  return h("section", { class: "empty-state" }, h("h2", { text: text("empty") }), h("p", { text: text("emptyBody") }));
}

function unavailableInboxState(): HTMLElement {
  return h("section", { class: "empty-state" },
    h("h2", { text: text("inboxUnavailable") }),
    h("p", { text: text("inboxUnavailableBody") }),
    button(text("retry"), refreshInbox, "secondary", false, "retry-inbox"),
  );
}

function skeleton(label = text("loading")): HTMLElement {
  return h("div", { class: "skeleton", role: "status", text: label });
}

function appendMessages(container: HTMLElement): void {
  if (notice) container.append(h("div", { id: "action-notice", class: "notice success", role: "status", tabindex: "-1", text: notice }));
  if (errorCode) container.append(h("div", { id: "action-error", class: "notice error", role: "alert", tabindex: "-1", text: text((errorCode in COPY.en ? errorCode : "genericError") as keyof (typeof COPY)["en"]) }));
}

function clearMessages(): void {
  notice = "";
  errorCode = "";
}

function actionable(item: VerifiedInboxItem): boolean {
  return item.status === "pending" && Math.floor(Date.now() / 1000) < item.payload.expires_at;
}

function remaining(expiresAt: number): string {
  const seconds = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
  if (seconds === 0) return text("expired");
  const minutes = Math.ceil(seconds / 60);
  return locale === "zh-TW" ? `${minutes} 分鐘` : `${minutes} min`;
}

async function jsonFetch(path: string, method: "POST" | "DELETE", body: unknown): Promise<Response> {
  return await fetch(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

async function fetchJson<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`relay_${response.status}`);
  return await response.json() as T;
}

function base64UrlBytes(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

function canShare(): boolean {
  return typeof (navigator as Navigator & { share?: (data?: ShareData) => Promise<void> }).share === "function";
}

function isIos(): boolean {
  return /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
}

function isStandalone(): boolean {
  return matchMedia("(display-mode: standalone)").matches || Boolean((navigator as Navigator & { standalone?: boolean }).standalone);
}

function serviceWorkerRegistration(): Promise<ServiceWorkerRegistration>;
function serviceWorkerRegistration(required: false): Promise<ServiceWorkerRegistration | undefined>;
async function serviceWorkerRegistration(required = true): Promise<ServiceWorkerRegistration | undefined> {
  if (!("serviceWorker" in navigator)) {
    if (required) throw new Error("service worker unavailable");
    return undefined;
  }
  const registration = await withTimeout(navigator.serviceWorker.getRegistration("/"), 4_000);
  if (!registration && required) throw new Error("service worker registration unavailable");
  return registration;
}

async function withTimeout<T>(promise: Promise<T>, milliseconds: number): Promise<T> {
  let timer = 0;
  const timeout = new Promise<never>((_, reject) => {
    timer = window.setTimeout(() => reject(new Error("operation timed out")), milliseconds);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    window.clearTimeout(timer);
  }
}

async function updateBadge(count: number): Promise<void> {
  const badging = navigator as Navigator & { setAppBadge?: (value?: number) => Promise<void>; clearAppBadge?: () => Promise<void> };
  try {
    if (count > 0) await badging.setAppBadge?.(count);
    else await badging.clearAppBadge?.();
  } catch {
    // Badging is optional presentation; verified inbox state remains visible.
  }
}

async function copyPairingCode(): Promise<void> {
  clearMessages();
  try {
    await navigator.clipboard.writeText(pairingToken);
    notice = text("copied");
    announce(notice);
  } catch {
    errorCode = "genericError";
    announce(text("genericError"));
  }
  render();
}

async function sharePairingCode(): Promise<void> {
  await navigator.share({ title: "Breaker", text: pairingToken });
}

function announce(message: string): void {
  liveRegion.textContent = "";
  requestAnimationFrame(() => { liveRegion.textContent = message; });
}

function requiredElement(id: string): HTMLElement {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing #${id}`);
  return element;
}

function svgIcon(path: string): SVGSVGElement {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const element = document.createElementNS(namespace, "path");
  element.setAttribute("d", path);
  svg.append(element);
  return svg;
}

function inboxIcon(): string { return "M4 5.5h16v13H4z M4 13h4l2 2h4l2-2h4"; }
function pairingIcon(): string { return "M9 12a3 3 0 0 1 3-3h3.5a3.5 3.5 0 0 1 0 7H14 M15 12a3 3 0 0 1-3 3H8.5a3.5 3.5 0 0 1 0-7H10"; }
function settingsIcon(): string { return "M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z M19 12l2-1-2-3-2 .5-1-2.5h-4L10 5.5 8 5 6 8l-3 .5v4L6 14l.5 3L10 19l2 2 2-2 3 .5 2-3-1-2.5z"; }

languageButton.addEventListener("click", async () => {
  locale = locale === "en" ? "zh-TW" : "en";
  if (identity) {
    identity.locale = locale;
    await saveIdentity(identity);
  }
  render();
});

window.addEventListener("hashchange", () => {
  const target = location.hash.slice(1);
  if (target === "inbox" || target === "pairing" || target === "settings") navigate(target);
});
window.addEventListener("online", () => { if (route === "inbox") void refreshInbox(); else render(); });
window.addEventListener("offline", () => render());

async function start(): Promise<void> {
  if ("serviceWorker" in navigator) {
    try { await navigator.serviceWorker.register("/sw.js", { scope: "/" }); } catch (error) { console.error("service worker registration failed", error); }
  }
  identity = await loadIdentity();
  if (identity) {
    identity.contacts ??= {};
    locale = identity.locale;
    const hash = location.hash.slice(1);
    route = hash === "pairing" || hash === "settings" ? hash : "inbox";
  }
  render("main");
  if (identity && route === "inbox") await refreshInbox();
  if (identity && route === "pairing") await refreshPairingCode();
}

main.replaceChildren(skeleton());
void start().catch((error) => {
  console.error("companion startup failed", error);
  main.replaceChildren(h("div", { class: "panel fatal", role: "alert" }, h("h1", { text: "Breaker" }), h("p", { text: text("genericError") }), button(text("retry"), () => location.reload())));
});
