const SESSION = document.querySelector('meta[name="breaker-session"]').content;
const view = document.querySelector("#view");
const liveRegion = document.querySelector("#live-region");
const sideNavigation = document.querySelector("#side-navigation");
const bottomNavigation = document.querySelector("#bottom-navigation");
const protectionBadge = document.querySelector("#protection-badge");
const languageButtons = [
  document.querySelector("#language-button"),
  document.querySelector("#mobile-language-button"),
];

const COPY = {
  en: {
    navHome: "Home", navAsk: "Ask", navInbox: "Inbox", navPartners: "Partners", navSettings: "Settings",
    protected: "Protection active", notProtected: "Setup in progress", protectedDetail: "Policy, partner, and hook are all active.", notProtectedDetail: "Finish the next step before relying on Breaker.",
    switchLanguage: "繁體中文", loading: "Loading your local state…", retry: "Try again", copied: "Copied", copy: "Copy",
    homeTitle: "A clear view of today", homeIntro: "Your boundary, current checkpoint, and the one action that matters next.",
    turnsRemain: "turns available", reset: "Resets", baseQuota: "Daily allowance", used: "Used today", grants: "Added by partners", round: "Checkpoint", integrationHealth: "Integration health", hookReady: "Hook has run", hookWaiting: "Waiting for an actual hook ping",
    nextStep: "Next step", continueTitle: "You are within today’s boundary", continueBody: "Nothing needs your attention. Continue when the work is worth another turn.",
    setupProfileTitle: "Tell Breaker how to address you", setupProfileBody: "Add your name and preferred language.", setupPolicyTitle: "Shape today’s boundary", setupPolicyBody: "Choose a daily allowance and local reset time.",
    pairPartnerTitle: "Pair with someone you trust", pairPartnerBody: "A partner can review a bounded request when your allowance is gone.", installIntegrationTitle: "Connect your agent", installIntegrationBody: "Review and install the local hook configuration.",
    confirmHookTitle: "Approve and exercise the hook", confirmHookBody: "For Codex, approve it in /hooks, then start a new agent session so Breaker receives a ping.", requestHelpTitle: "Today’s allowance is complete", requestHelpBody: "Ask a partner for a small, explicit extension.",
    begin: "Begin", openPartners: "Open partners", openSettings: "Open settings", askPartner: "Ask a partner", viewRequest: "View request",
    currentRequest: "Current request", pending: "Waiting for a response", denied: "Declined", expired: "Expired", redeemed: "Redeemed", cancelled: "Cancelled", granted: "Granted",
    reason: "Reason", partner: "Partner", expires: "Expires", cancelAndReassign: "Cancel and ask someone else", syncNow: "Check for a response",
    askTitle: "Ask for a little more room", askIntro: "Choose one trusted person, explain the moment, and keep the request bounded.",
    quotaStillAvailable: "You still have turns available", quotaStillAvailableBody: "Breaker only opens a partner request after the daily allowance has been used.",
    choosePartner: "Who would you like to ask?", chooseReason: "What would the extra turns help you finish?", reasonHint: "This text is signed. In relay mode, the relay operator can read it.",
    privateExplain: "I’ll explain privately instead", privateExplainHint: "The signed request will only say that you will explain privately.", transport: "How should this travel?",
    relay: "Relay", relayDesc: "Publish and check automatically.", manual: "Direct exchange", manualDesc: "Copy one signed item at each step.", relayNotConfigured: "Set up a relay first.",
    sendRequest: "Send request", manualRequestReady: "Your signed request is ready", manualRequestHelp: "Send this once to your partner. They can paste it into their Inbox.",
    manualRedeem: "Apply a direct response", grantToken: "Signed grant", redeem: "Verify and redeem", denialToken: "Signed decline", applyDenial: "Verify decline", responseDeclined: "Verified decline applied", requestSent: "Request sent. Breaker will keep checking while this page is open.",
    pollingFailed: "Automatic checking paused", pollingFailedBody: "The relay could not be reached. Retry explicitly, or cancel this request and start a direct exchange.", retryPolling: "Retry relay", useDirectExchange: "Cancel and use direct exchange",
    inboxTitle: "Requests that need your judgment", inboxIntro: "Names and reasons are shown first. Every decision is signed locally from the exact verified request on screen.", refresh: "Refresh", noInbox: "Nothing needs your decision", noInboxBody: "New relay requests will appear here after they have been verified locally.",
    requester: "From", maximum: "Maximum", grantAmount: "Turns to grant", grantAction: "Review grant", confirmGrant: "Confirm grant", denyAction: "Decline", confirmDeny: "Confirm decline", keepRequest: "Keep request",
    grantSummary: "You are granting {turns} turns. This decision is signed locally and cannot be changed on the relay.", denySummary: "Decline this request? The requester will be able to cancel it and ask someone else.",
    manualInbox: "Review a direct request", requestToken: "Signed request", inspect: "Verify and review", manualGrantReady: "The signed grant is ready", manualGrantHelp: "Send this once to the requester. Only their local Breaker can redeem it.", manualDenialReady: "The signed decline is ready", manualDenialHelp: "Send this once to the requester. Their local Breaker will verify who declined this exact request.",
    partnersTitle: "People in your safety circle", partnersIntro: "Invite from this computer. Your partner accepts on their phone; authorization remains a separate decision.", createPairing: "Invite a partner", pairingReady: "Your phone invitation", pairingHelp: "Ask your partner to scan this QR with their phone camera. If scanning is inconvenient, they can enter the short code in Breaker Companion.",
    pairingCode: "Short code", pairingWaiting: "Waiting for your partner", pairingWaitingBody: "Keep this page open while they confirm the invitation on their phone.", checkPairing: "Check now", newPairing: "Create a new invitation", relayPairingRequired: "Connect the Companion relay first", relayPairingRequiredBody: "Phone pairing uses your configured relay to return the partner’s signed acceptance. Breaker still verifies it locally.",
    partnerAccepted: "Your partner responded", partnerAcceptedBody: "Compare this fingerprint with your partner before adding the contact.", fingerprint: "Short fingerprint", confirmFingerprint: "I compared this fingerprint", importContact: "Add as contact", importedOnly: "Contact added. They are not authorized yet.",
    authorize: "Authorize", authorizeTitle: "Allow this person to approve your requests?", authorizeBody: "This changes who can unlock a checkpoint. A second or later partner waits through the policy delay.", confirmAuthorize: "Confirm authorization", authorized: "Authorized", waiting: "Waiting for policy delay", contactOnly: "Contact only", noContacts: "No contacts yet",
    settingsTitle: "Settings and integrations", settingsIntro: "Human-facing choices stay prominent; protocol details remain available when you need to verify them.",
    profile: "Profile", displayName: "Display name", language: "Language", saveProfile: "Save profile", policy: "Daily policy", dailyTurns: "Daily allowance", timeZone: "Reset time zone", schedule: "Partner grant limits", scheduleHint: "Comma-separated maximums for successive checkpoints.",
    advanced: "Advanced policy settings", requestExpiry: "Request expiry (seconds)", grantExpiry: "Grant expiry (seconds)", relaxationDelay: "Relaxation delay (seconds)", requestBudget: "Requests per day", reviewPolicy: "Review policy change",
    policyPreview: "Policy change preview", appliesAt: "Applies at", relaxationNotice: "This widens the boundary, so it waits through the current relaxation delay.", immediateNotice: "This change can apply immediately.", pendingCleared: "The existing pending policy change will be cleared.", noPolicyChanges: "These values match the active policy.", previewReceipt: "Bound preview receipt", confirmPolicy: "Confirm policy change",
    relaySettings: "Relay", relayUrl: "Self-hosted relay URL", relaySafety: "HTTPS is required except for explicit loopback HTTP. Breaker checks the service and protocol versions before saving.", preferredTransport: "Preferred transport", saveRelay: "Verify and save relay",
    integrations: "Agent integration", agent: "Agent", previewIntegration: "Preview changes", integrationPreview: "Configuration preview", configPath: "Configuration file", previewHash: "Preview hash", applyIntegration: "Back up and apply", codexApproval: "Codex requires one final user action: open /hooks and approve this unmanaged hook. Breaker does not bypass that trust step.",
    installed: "Installed", lastPing: "Last actual hook ping", never: "Not yet received", securityDetails: "Verified security details", publicKey: "Public key", policyId: "Policy ID", relayVisibility: "The relay can see signed request metadata and the reason. It cannot sign or redeem grants.",
    setupTitle: "Set up Breaker once", setupIntro: "Four short steps establish your local boundary. Protection only turns on after the installed hook actually runs.", setupProfile: "Profile", setupPolicy: "Policy", setupPartner: "Partner", setupIntegration: "Integration", setupComplete: "Protection is active", setupCompleteBody: "Breaker has a policy, an authorized partner, and a hook that has actually run.",
    next: "Continue", stepComplete: "complete", stepCurrent: "current", localOnly: "Keys and quota stay on this device", localOnlyBody: "The browser talks only to a random loopback port. Signing, verification, and quota writes happen in the local Rust process.",
    error_invalid_input: "Some information is missing or invalid. Review the highlighted step and try again.", error_relay_unavailable: "The relay could not be verified or reached. Retry, or choose direct exchange.", error_quota_available: "A request cannot open while turns remain.", error_request_pending: "A request is already waiting. Cancel it before asking someone else.", error_expired: "That signed item has expired. Start the step again.", error_identity_mismatch: "This signed item belongs to a different person.", error_preview_changed: "The underlying settings changed. Review a fresh preview before applying.", error_integration_blocked: "The agent integration could not be safely changed. Check the agent version, file format, and permissions.", error_local_error: "Breaker could not complete the local operation. Retry; if it continues, open the security details for diagnostics.", error_default: "The action could not be completed.",
  },
  "zh-TW": {
    navHome: "首頁", navAsk: "求助", navInbox: "收件匣", navPartners: "夥伴", navSettings: "設定",
    protected: "保護已啟用", notProtected: "設定進行中", protectedDetail: "政策、夥伴與 hook 都已生效。", notProtectedDetail: "完成下一步後，再把 Breaker 當成保護邊界。",
    switchLanguage: "English", loading: "正在讀取本機狀態…", retry: "再試一次", copied: "已複製", copy: "複製",
    homeTitle: "清楚看見今天的狀態", homeIntro: "你的剩餘額度、目前 checkpoint，以及現在唯一需要做的事。",
    turnsRemain: "次可用", reset: "重置時間", baseQuota: "每日額度", used: "今日已用", grants: "夥伴加碼", round: "目前 checkpoint", integrationHealth: "整合狀態", hookReady: "Hook 已實際執行", hookWaiting: "等待實際 Hook Ping",
    nextStep: "下一步", continueTitle: "你仍在今天的界線內", continueBody: "目前沒有需要處理的事。值得時，再使用下一次互動。",
    setupProfileTitle: "先讓 Breaker 知道怎麼稱呼你", setupProfileBody: "填入名稱與偏好語言。", setupPolicyTitle: "設定今天的界線", setupPolicyBody: "選擇每日額度與當地重置時間。",
    pairPartnerTitle: "與信任的人配對", pairPartnerBody: "額度用完時，夥伴可以審核一個有上限的請求。", installIntegrationTitle: "連接你的 Agent", installIntegrationBody: "先預覽，再安裝本機 hook 設定。",
    confirmHookTitle: "核准並實際執行 hook", confirmHookBody: "若使用 Codex，請在 /hooks 核准，接著開啟新的 agent 工作階段，讓 Breaker 收到 ping。", requestHelpTitle: "今天的額度已用完", requestHelpBody: "向夥伴提出一個小而明確的加碼請求。",
    begin: "開始", openPartners: "前往夥伴", openSettings: "前往設定", askPartner: "向夥伴求助", viewRequest: "查看請求",
    currentRequest: "目前請求", pending: "等待回覆", denied: "已婉拒", expired: "已逾期", redeemed: "已兌換", cancelled: "已取消", granted: "已核准",
    reason: "原因", partner: "夥伴", expires: "到期時間", cancelAndReassign: "取消並改問其他人", syncNow: "檢查回覆",
    askTitle: "請夥伴多留一點空間", askIntro: "選一位信任的人、說明此刻的需要，並讓請求維持明確上限。",
    quotaStillAvailable: "你仍有可用額度", quotaStillAvailableBody: "每日額度用完後，Breaker 才會開放夥伴請求。",
    choosePartner: "你想詢問誰？", chooseReason: "額外的次數會幫你完成什麼？", reasonHint: "這段文字會被簽署；relay 模式下，relay 營運者可以讀取。",
    privateExplain: "我會私下說明", privateExplainHint: "簽署的請求只會寫明你將私下說明。", transport: "要怎麼傳遞？",
    relay: "Relay", relayDesc: "自動發布並檢查結果。", manual: "直接交換", manualDesc: "每一步各複製一次簽署資料。", relayNotConfigured: "請先設定 relay。",
    sendRequest: "送出請求", manualRequestReady: "簽署請求已準備好", manualRequestHelp: "把這段資料傳給夥伴一次；對方可在收件匣貼上。",
    manualRedeem: "套用直接回覆", grantToken: "簽署 Grant", redeem: "驗證並兌換", denialToken: "簽署婉拒", applyDenial: "驗證婉拒", responseDeclined: "已套用通過驗證的婉拒", requestSent: "請求已送出。只要此頁開著，Breaker 會持續檢查。",
    pollingFailed: "自動檢查已暫停", pollingFailedBody: "目前無法連上 Relay。請明確重試，或取消這筆請求後改用直接交換。", retryPolling: "重試 Relay", useDirectExchange: "取消並改用直接交換",
    inboxTitle: "需要你判斷的請求", inboxIntro: "先看姓名與原因。每個決定都只會針對畫面上這筆已驗證請求，在本機簽署。", refresh: "重新整理", noInbox: "目前沒有待處理請求", noInboxBody: "新的 relay 請求經本機驗證後會出現在這裡。",
    requester: "來自", maximum: "最高可核准", grantAmount: "核准次數", grantAction: "檢視核准", confirmGrant: "確認核准", denyAction: "婉拒", confirmDeny: "確認婉拒", keepRequest: "保留請求",
    grantSummary: "你將核准 {turns} 次。這個決定會在本機簽署，relay 上無法更改。", denySummary: "要婉拒這個請求嗎？對方之後可以取消並改問其他人。",
    manualInbox: "審核直接收到的請求", requestToken: "簽署請求", inspect: "驗證並檢視", manualGrantReady: "簽署 Grant 已準備好", manualGrantHelp: "把這段資料傳給請求者一次；只有對方的本機 Breaker 能兌換。", manualDenialReady: "簽署婉拒已準備好", manualDenialHelp: "把這段資料傳給請求者一次；對方的 Breaker 會驗證是誰婉拒了這筆特定請求。",
    partnersTitle: "你的信任圈", partnersIntro: "從這台電腦發出邀請，由夥伴在手機接受；是否授權仍是另一個明確決定。", createPairing: "邀請夥伴", pairingReady: "手機配對邀請", pairingHelp: "請夥伴用手機相機掃描這個 QR。若不方便掃描，也可以在 Breaker 手機夥伴端輸入短碼。",
    pairingCode: "短碼", pairingWaiting: "正在等待夥伴", pairingWaitingBody: "請保持此頁開啟，等對方在手機確認邀請。", checkPairing: "立即檢查", newPairing: "建立新邀請", relayPairingRequired: "請先連接手機夥伴端 Relay", relayPairingRequiredBody: "手機配對會透過你設定的 Relay 傳回夥伴簽署的接受結果，Breaker 仍會在本機驗證。",
    partnerAccepted: "夥伴已回應", partnerAcceptedBody: "加入聯絡人前，請與夥伴比對這組短指紋。", fingerprint: "短指紋", confirmFingerprint: "我已比對這組指紋", importContact: "加入聯絡人", importedOnly: "已加入聯絡人，但尚未授權。",
    authorize: "授權", authorizeTitle: "允許這個人核准你的請求嗎？", authorizeBody: "這會改變能解開 checkpoint 的人。第二位之後的夥伴必須等待政策延遲。", confirmAuthorize: "確認授權", authorized: "已授權", waiting: "等待政策延遲", contactOnly: "僅聯絡人", noContacts: "尚無聯絡人",
    settingsTitle: "設定與整合", settingsIntro: "主要畫面只放人需要做的選擇；需要驗證時，技術細節仍可展開。",
    profile: "個人偏好", displayName: "顯示名稱", language: "語言", saveProfile: "儲存偏好", policy: "每日政策", dailyTurns: "每日額度", timeZone: "重置時區", schedule: "各 checkpoint 的最高加碼", scheduleHint: "用逗號分隔每一輪的最高值。",
    advanced: "進階政策設定", requestExpiry: "請求有效秒數", grantExpiry: "Grant 有效秒數", relaxationDelay: "放寬政策延遲秒數", requestBudget: "每日最多請求數", reviewPolicy: "檢視政策變更",
    policyPreview: "政策變更預覽", appliesAt: "生效時間", relaxationNotice: "這會放寬界線，因此需等待目前的放寬延遲。", immediateNotice: "這項變更可以立即生效。", pendingCleared: "現有的待生效政策會被清除。", noPolicyChanges: "這些數值與目前政策相同。", previewReceipt: "已綁定的預覽收據", confirmPolicy: "確認政策變更",
    relaySettings: "Relay", relayUrl: "自架 Relay 網址", relaySafety: "除明確的 loopback HTTP 外，一律要求 HTTPS。儲存前會檢查服務與協定版本。", preferredTransport: "偏好傳遞方式", saveRelay: "驗證並儲存 Relay",
    integrations: "Agent 整合", agent: "Agent", previewIntegration: "預覽修改", integrationPreview: "設定修改預覽", configPath: "設定檔", previewHash: "預覽 Hash", applyIntegration: "備份並套用", codexApproval: "Codex 仍需最後一個使用者動作：在 /hooks 核准這個非受管 hook。Breaker 不會繞過信任步驟。",
    installed: "已安裝", lastPing: "最近一次實際 Hook Ping", never: "尚未收到", securityDetails: "已驗證的安全細節", publicKey: "Public Key", policyId: "Policy ID", relayVisibility: "Relay 可讀取簽署請求的中繼資料與原因，但不能簽署或兌換 Grant。",
    setupTitle: "只需設定 Breaker 一次", setupIntro: "四個短步驟建立本機界線。安裝的 hook 實際執行後，保護才會啟用。", setupProfile: "個人", setupPolicy: "政策", setupPartner: "夥伴", setupIntegration: "整合", setupComplete: "保護已啟用", setupCompleteBody: "Breaker 已具備政策、授權夥伴，以及確實執行過的 hook。",
    next: "繼續", stepComplete: "已完成", stepCurrent: "目前步驟", localOnly: "金鑰與額度只留在這台裝置", localOnlyBody: "瀏覽器只連線到隨機 loopback port；簽署、驗證與額度寫入都由本機 Rust 程序完成。",
    error_invalid_input: "有些資料缺漏或格式不正確，請檢查這個步驟後再試一次。", error_relay_unavailable: "無法驗證或連上 Relay。你可以重試，或改用直接交換。", error_quota_available: "仍有額度時不能提出夥伴請求。", error_request_pending: "已有請求等待中；請先取消，再改問其他人。", error_expired: "這筆簽署資料已逾期，請重新開始。", error_identity_mismatch: "這筆簽署資料屬於其他人。", error_preview_changed: "底層設定已變更，請重新檢視預覽。", error_integration_blocked: "無法安全修改 Agent 整合。請檢查版本、檔案格式與權限。", error_local_error: "Breaker 無法完成本機操作。請重試；若持續發生，可展開安全細節進行診斷。", error_default: "無法完成這個動作。",
  },
};

const NAV = [
  ["home", "navHome", "home"], ["ask", "navAsk", "ask"], ["inbox", "navInbox", "inbox"],
  ["partners", "navPartners", "users"], ["settings", "navSettings", "settings"],
];

let state = null;
let locale = navigator.language.toLowerCase().startsWith("zh") ? "zh-TW" : "en";
const initialRoute = location.hash.slice(1);
let route = NAV.some(([name]) => name === initialRoute) ? initialRoute : "home";
let inboxCache = null;
let pollTimer = null;
let pollingFailure = null;
let transportOverride = null;
let pairingSession = null;
let pairingTimer = null;
let pairingPollPending = false;

class ApiError extends Error {
  constructor(body, status) { super(body.code || "request_failed"); this.body = body; this.status = status; }
}

function t(key, params = {}) {
  let value = COPY[locale][key] ?? COPY.en[key] ?? key;
  for (const [name, replacement] of Object.entries(params)) value = value.replace(`{${name}}`, replacement);
  return value;
}

async function api(path, options = {}) {
  const headers = { ...(options.headers ?? {}), "X-Breaker-Session": SESSION };
  if (options.method && options.method !== "GET") headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers, cache: "no-store" });
  let body;
  try { body = await response.json(); } catch { body = { code: "local_error", params: {}, recoveryActions: [] }; }
  if (!response.ok) throw new ApiError(body, response.status);
  return body;
}

function h(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name === "class") node.className = value;
    else if (name === "text") node.textContent = value;
    else if (name.startsWith("on") && typeof value === "function") node.addEventListener(name.slice(2).toLowerCase(), value);
    else if (name in node && !name.startsWith("aria")) node[name] = value;
    else node.setAttribute(name, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function icon(name) {
  const paths = {
    home: ["M3 10.5 10 4l7 6.5", "M5 9.5V17h10V9.5", "M8 17v-4h4v4"],
    ask: ["M4 5.5h12v8H9l-4 3v-3H4z", "M7 8.5h6", "M7 11h4"],
    inbox: ["M3.5 5h13v11h-13z", "M3.5 11h3l1.5 2h4l1.5-2h3"],
    users: ["M7.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z", "M2.5 17c.4-3 2-5 5-5s4.6 2 5 5", "M13 6a2.5 2.5 0 0 1 0 5", "M14 12c2.3 0 3.7 1.4 4 4"],
    settings: ["M10 3v2", "M10 15v2", "M3 10h2", "M15 10h2", "M5 5l1.4 1.4", "M13.6 13.6 15 15", "M15 5l-1.4 1.4", "M6.4 13.6 5 15", "M10 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z"],
  };
  const svgNode = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svgNode.setAttribute("viewBox", "0 0 20 20"); svgNode.setAttribute("aria-hidden", "true");
  for (const data of paths[name]) { const path = document.createElementNS(svgNode.namespaceURI, "path"); path.setAttribute("d", data); svgNode.append(path); }
  return h("span", { class: "nav-icon" }, svgNode);
}

function button(label, action, style = "button") { return h("button", { class: style, type: "button", onclick: action }, label); }
function field(label, control, hint) {
  if (!control.id) control.id = `field-${crypto.randomUUID()}`;
  return h("div", { class: "field" }, h("label", { text: label, htmlFor: control.id }), control, hint ? h("p", { class: "field-hint", text: hint }) : null);
}
function pageHeader(title, intro, action) { return h("header", { class: "page-header" }, h("div", { class: "page-header-copy" }, h("h1", { text: title }), h("p", { class: "page-intro", text: intro })), action); }
function panel(title, body, className = "panel") { return h("section", { class: className }, title ? h("div", { class: "panel-heading" }, h("h2", { text: title })) : null, body); }
function statusTag(text, kind = "neutral") { return h("span", { class: `status-tag ${kind}`, text }); }
function announce(message) { liveRegion.textContent = ""; requestAnimationFrame(() => { liveRegion.textContent = message; }); }

function formatTime(timestamp) {
  if (!timestamp) return t("never");
  const timeZone = state?.policy?.active?.time_zone || Intl.DateTimeFormat().resolvedOptions().timeZone;
  return new Intl.DateTimeFormat(locale, { timeZone, dateStyle: "medium", timeStyle: "short" }).format(new Date(timestamp * 1000));
}

function errorMessage(error) {
  const code = error instanceof ApiError ? error.body.code : "default";
  return COPY[locale][`error_${code}`] ?? COPY.en[`error_${code}`] ?? t("error_default");
}

function showError(error, container = view) {
  container.querySelector(".notice.error")?.remove();
  const notice = h("div", { class: "notice error", role: "alert" }, h("p", { text: errorMessage(error) }));
  container.prepend(notice); announce(errorMessage(error));
}

async function busy(node, operation) {
  node.disabled = true; node.classList.add("busy");
  try { return await operation(); } finally { node.disabled = false; node.classList.remove("busy"); }
}

async function copyText(value, node) {
  try { await navigator.clipboard.writeText(value); const old = node.textContent; node.textContent = t("copied"); announce(t("copied")); setTimeout(() => { node.textContent = old; }, 1400); }
  catch (error) { showError(error); }
}

async function loadState(renderAfter = true) {
  state = await api("/api/v1/state");
  if (state.preferences.display_name) locale = state.preferences.locale === "zh-tw" ? "zh-TW" : "en";
  document.documentElement.lang = locale;
  if (!state.preferences.display_name) route = "setup";
  if (renderAfter) render();
}

function renderNavigation() {
  const make = ([target, label, image]) => {
    const current = route === target;
    return h("button", { class: "nav-button", type: "button", "aria-current": current ? "page" : null, onclick: () => navigate(target) }, icon(image), h("span", { text: t(label) }));
  };
  sideNavigation.replaceChildren(...NAV.map(make)); bottomNavigation.replaceChildren(...NAV.map(make));
  const ready = state?.readiness?.protected;
  protectionBadge.className = `protection-badge ${ready ? "protected" : ""}`;
  protectionBadge.replaceChildren(h("strong", {}, h("span", { class: "status-dot" }), ready ? t("protected") : t("notProtected")), h("span", { text: ready ? t("protectedDetail") : t("notProtectedDetail") }));
  for (const languageButton of languageButtons) languageButton.textContent = t("switchLanguage");
}

function navigate(target) {
  stopPairingPolling(); route = target; inboxCache = null; history.replaceState(null, "", target === "home" ? location.pathname : `#${target}`); render(); window.scrollTo({ top: 0, left: 0, behavior: "auto" });
}

function render() {
  renderNavigation(); view.setAttribute("aria-busy", "false"); view.classList.remove("is-entering");
  const content = route === "setup" ? renderSetup() : route === "ask" ? renderAsk() : route === "inbox" ? renderInbox() : route === "partners" ? renderPartners() : route === "settings" ? renderSettings() : renderHome();
  view.replaceChildren(content); requestAnimationFrame(() => view.classList.add("is-entering")); view.focus({ preventScroll: true });
}

function renderHome() {
  const quota = state.quota;
  const allowance = quota.base_turns + quota.redeemed_turns;
  const quotaPanel = panel(null, h("div", { class: "stack" }, h("div", { class: "quota-panel" },
    h("div", {}, h("p", { class: "muted", text: t("turnsRemain") }), h("p", { class: "quota-value" }, String(quota.available_turns), " ", h("span", { text: t("turnsRemain") })), h("progress", { class: "quota-track", max: allowance || 1, value: quota.available_turns, "aria-label": t("turnsRemain") })),
    h("div", { class: "quota-meta" }, h("p", { class: "muted small", text: t("reset") }), h("strong", { class: "tabular", text: formatTime(state.resetAt) }), h("p", { class: "muted small", text: `${t("round")} ${quota.grant_index + 1}` }))
  ), h("dl", { class: "quota-breakdown" }, definition(t("baseQuota"), String(quota.base_turns)), definition(t("grants"), `+${quota.redeemed_turns}`), definition(t("used"), String(quota.consumed_turns)))), "panel panel-raised");
  const integration = panel(t("integrationHealth"), h("div", { class: "row-between" }, h("span", { class: "muted", text: state.readiness.hookPing ? t("hookReady") : t("hookWaiting") }), statusTag(state.readiness.hookPing ? t("protected") : t("notProtected"), state.readiness.hookPing ? "good" : "neutral")));
  const action = nextAction();
  const latest = state.latestRequest ? currentRequestPanel() : null;
  const next = h("section", { class: "next-step" }, h("div", {}, h("h2", { text: action.title }), h("p", { text: action.body })), button(action.label, () => navigate(action.route)));
  return h("div", { class: "stack" }, pageHeader(t("homeTitle"), t("homeIntro")), quotaPanel, next, integration, latest);
}

function nextAction() {
  const map = {
    setupProfile: ["setupProfileTitle", "setupProfileBody", "begin", "setup"], setupPolicy: ["setupPolicyTitle", "setupPolicyBody", "begin", "setup"],
    pairPartner: ["pairPartnerTitle", "pairPartnerBody", "openPartners", "partners"], installIntegration: ["installIntegrationTitle", "installIntegrationBody", "openSettings", "settings"],
    confirmHook: ["confirmHookTitle", "confirmHookBody", "openSettings", "settings"], requestHelp: ["requestHelpTitle", "requestHelpBody", "askPartner", "ask"],
    continue: ["continueTitle", "continueBody", "openSettings", "settings"],
  };
  const item = map[state.nextAction] || map.continue;
  return { title: t(item[0]), body: t(item[1]), label: t(item[2]), route: item[3] };
}

function currentRequestPanel() {
  const request = state.latestRequest;
  const names = Object.fromEntries(state.contacts.map((contact) => [contact.publicKey, contact.displayName]));
  const tagKind = request.status === "pending" ? "" : request.status === "redeemed" ? "good" : "neutral";
  return panel(
    t("currentRequest"),
    h("div", { class: "stack-tight" },
      h("div", { class: "row-between" }, h("strong", { text: names[request.partner] || request.partner }), statusTag(t(request.status) || request.status, tagKind)),
      h("p", { class: "reason", dir: "auto", text: request.reason }),
      h("div", { class: "definition-list" }, definition(t("expires"), formatTime(request.expiresAt)), definition(t("round"), String(request.round))),
    ),
  );
}

function definition(term, value) { return h("div", {}, h("dt", { text: term }), h("dd", { text: value })); }

function renderAsk() {
  const content = h("div", { class: "stack" }, pageHeader(t("askTitle"), t("askIntro")));
  if (state.latestRequest?.status === "pending") {
    const request = state.latestRequest;
    const actions = h("div", { class: "row-wrap" });
    const sync = button(t("syncNow"), async () => { await busy(sync, async () => { try { await api("/api/v1/requests/sync", post({})); pollingFailure = null; await loadState(); startPolling(); } catch (error) { pollingFailure = error; render(); announce(t("pollingFailed")); } }); });
    const cancel = button(t("cancelAndReassign"), async () => { await busy(cancel, async () => { try { await api("/api/v1/requests/cancel", post({ requestId: request.requestId })); pollingFailure = null; await loadState(); } catch (error) { showError(error); } }); }, "button danger");
    actions.append(sync, cancel); content.append(currentRequestPanel(), actions);
    if (pollingFailure) content.append(pollingFailurePanel(request));
    content.append(manualRedeemPanel()); return content;
  }
  if (state.quota.available_turns > 0) {
    content.append(panel(t("quotaStillAvailable"), h("div", { class: "empty-state" }, h("p", { text: t("quotaStillAvailableBody") }), button(t("navHome"), () => navigate("home"), "button secondary"))));
  } else if (!state.contacts.some((contact) => contact.authorized)) {
    content.append(panel(t("pairPartnerTitle"), h("div", { class: "empty-state" }, h("p", { text: t("pairPartnerBody") }), button(t("openPartners"), () => navigate("partners")))));
  } else content.append(requestForm());
  content.append(manualRedeemPanel()); return content;
}

function requestForm() {
  const form = h("form", { class: "panel stack", onsubmit: submitRequest });
  const partner = h("select", { name: "partner", required: true }, ...state.contacts.filter((contact) => contact.authorized).map((contact) => h("option", { value: contact.publicKey, text: contact.displayName })));
  const reason = h("textarea", { name: "reason", maxlength: 4096, placeholder: locale === "zh-TW" ? "例如：我想把測試跑完，確認今天的修改沒有破壞資料。" : "For example: I want to finish the test run and verify today’s changes." });
  const privateInput = h("input", { type: "checkbox", name: "privateExplanation" });
  privateInput.addEventListener("change", () => { reason.disabled = privateInput.checked; reason.required = !privateInput.checked; }); reason.required = true;
  const hasRelay = Boolean(state.preferences.relay_url);
  const preferred = transportOverride || (state.preferences.preferred_transport === "relay" && hasRelay ? "relay" : "manual");
  form.append(field(t("choosePartner"), partner), field(t("chooseReason"), reason, t("reasonHint")), h("label", { class: "checkbox" }, privateInput, h("span", {}, h("strong", { text: t("privateExplain") }), h("br"), h("span", { class: "small", text: t("privateExplainHint") }))),
    h("div", { class: "field" }, h("span", { class: "field-label", text: t("transport") }), h("div", { class: "choice-grid" }, transportChoice("relay", preferred, hasRelay), transportChoice("manual", preferred, true))),
    h("div", { class: "notice" }, h("p", { text: t("relayVisibility") })), h("div", { class: "row-wrap" }, h("button", { class: "button", type: "submit", text: t("sendRequest") })));
  return form;
}

function transportChoice(value, preferred, enabled) {
  return h("label", { class: "choice" }, h("input", { type: "radio", name: "transport", value, checked: value === preferred, disabled: !enabled }), h("strong", { text: t(value) }), h("span", { text: enabled ? t(`${value}Desc`) : t("relayNotConfigured") }));
}

async function submitRequest(event) {
  event.preventDefault(); const form = event.currentTarget; const submit = form.querySelector('[type="submit"]'); const data = new FormData(form);
  await busy(submit, async () => { try { const result = await api("/api/v1/requests", post({ partner: data.get("partner"), reason: data.get("reason") || "", privateExplanation: data.get("privateExplanation") === "on", transport: data.get("transport") })); transportOverride = null; pollingFailure = null; if (result.manualToken) form.replaceChildren(tokenResult(t("manualRequestReady"), t("manualRequestHelp"), result.manualToken)); else { announce(t("requestSent")); await loadState(); startPolling(); } } catch (error) { showError(error, form); } });
}

function manualRedeemPanel() {
  const grantInput = h("textarea", { name: "grant", required: true });
  const grantForm = h("form", { class: "stack-tight", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { const result = await api("/api/v1/manual/redeem", post({ grantToken: grantInput.value.trim() })); announce(`${t("redeemed")}: +${result.turns}`); grantInput.value = ""; pollingFailure = null; await loadState(); } catch (error) { showError(error, event.currentTarget); } }); } }, field(t("grantToken"), grantInput), h("div", {}, h("button", { class: "button secondary", type: "submit", text: t("redeem") })));
  const denialInput = h("textarea", { name: "denial", required: true });
  const denialForm = h("form", { class: "stack-tight", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { await api("/api/v1/manual/apply-denial", post({ denialToken: denialInput.value.trim() })); announce(t("responseDeclined")); denialInput.value = ""; pollingFailure = null; await loadState(); } catch (error) { showError(error, event.currentTarget); } }); } }, field(t("denialToken"), denialInput), h("div", {}, h("button", { class: "button secondary", type: "submit", text: t("applyDenial") })));
  return panel(t("manualRedeem"), h("div", { class: "split-even response-grid" }, grantForm, denialForm));
}

function tokenResult(title, help, token) {
  const copy = button(t("copy"), () => copyText(token, copy), "button secondary");
  return h("div", { class: "stack-tight" }, h("h2", { text: title }), h("p", { class: "muted", text: help }), h("output", { class: "manual-token", text: token }), h("div", {}, copy));
}

function pollingFailurePanel(request) {
  const retry = button(t("retryPolling"), async () => { await busy(retry, async () => { try { await api("/api/v1/requests/sync", post({})); pollingFailure = null; await loadState(); startPolling(); } catch (error) { pollingFailure = error; render(); announce(t("pollingFailed")); } }); });
  const direct = button(t("useDirectExchange"), async () => { await busy(direct, async () => { try { await api("/api/v1/requests/cancel", post({ requestId: request.requestId })); pollingFailure = null; transportOverride = "manual"; await loadState(); } catch (error) { showError(error); } }); }, "button quiet");
  return h("section", { class: "notice error stack-tight", role: "alert" }, h("h2", { text: t("pollingFailed") }), h("p", { text: t("pollingFailedBody") }), h("div", { class: "row-wrap" }, retry, direct));
}

function startPolling() { clearInterval(pollTimer); pollTimer = setInterval(async () => { if (route !== "ask" || state.latestRequest?.status !== "pending") return clearInterval(pollTimer); try { await api("/api/v1/requests/sync", post({})); pollingFailure = null; await loadState(); } catch (error) { clearInterval(pollTimer); pollingFailure = error; render(); announce(t("pollingFailed")); } }, 4000); }

function renderInbox() {
  const hasRelay = Boolean(state.preferences.relay_url);
  const refreshButton = button(t("refresh"), () => refreshInbox(root), "button secondary");
  refreshButton.disabled = !hasRelay;
  const initial = hasRelay
    ? h("p", { class: "muted", text: t("loading") })
    : h("div", { class: "empty-state" }, h("h3", { text: t("noInbox") }), h("p", { text: t("manualDesc") }));
  const root = h("div", { class: "stack" }, pageHeader(t("inboxTitle"), t("inboxIntro"), refreshButton), h("div", { id: "inbox-list" }, initial), manualInspectPanel());
  if (hasRelay) queueMicrotask(() => refreshInbox(root));
  return root;
}

async function refreshInbox(root) {
  const list = root.querySelector("#inbox-list");
  try { inboxCache = await api("/api/v1/inbox"); if (!inboxCache.requests.length) list.replaceChildren(h("div", { class: "empty-state" }, h("h3", { text: t("noInbox") }), h("p", { text: t("noInboxBody") }))); else list.replaceChildren(h("div", { class: "stack" }, ...inboxCache.requests.map(decisionCard))); } catch (error) { list.replaceChildren(); showError(error, list); }
}

function decisionCard(request) {
  const card = h("article", { class: "panel" });
  card.append(h("div", { class: "row-between" }, h("div", {}, h("h2", { text: request.requesterName || request.requesterKey }), h("p", { class: "muted small", text: `${t("round")} ${request.round}` })), statusTag(request.status === "pending" ? t("pending") : t(request.status), request.status === "granted" ? "good" : "neutral")), h("p", { class: "reason", dir: "auto", text: request.reason || t("privateExplain") }), h("dl", { class: "definition-list" }, definition(t("maximum"), String(request.maximumTurns)), definition(t("expires"), formatTime(request.expiresAt))));
  if (request.status === "pending" && !request.expired) card.append(decisionControls(request, card));
  card.append(securityDetails([[t("publicKey"), request.requesterKey], ["Request ID", request.requestId]])); return card;
}

function decisionControls(request, card) {
  const turns = h("input", { type: "number", min: 1, max: request.maximumTurns, value: Math.min(5, request.maximumTurns), "aria-label": t("grantAmount") });
  const controls = h("div", { class: "row mobile-stack" }, turns);
  const grant = button(t("grantAction"), () => { const amount = Number(turns.value); controls.replaceChildren(h("div", { class: "notice grow" }, h("p", { text: t("grantSummary", { turns: amount }) })), button(t("confirmGrant"), () => submitGrant(request, amount, card)), button(t("keepRequest"), () => card.replaceChild(decisionControls(request, card), controls), "button quiet")); });
  const deny = button(t("denyAction"), () => { controls.replaceChildren(h("div", { class: "notice grow" }, h("p", { text: t("denySummary") })), button(t("confirmDeny"), () => submitDeny(request, card), "button danger"), button(t("keepRequest"), () => card.replaceChild(decisionControls(request, card), controls), "button quiet")); }, "button danger");
  controls.append(grant, deny); return controls;
}

async function submitGrant(request, turns, card) { const trigger = card.querySelector(".button:not(.quiet)"); await busy(trigger, async () => { try { const result = await api("/api/v1/inbox/grant", post({ receipt: request.receipt, turns })); if (result.manualToken) card.replaceChildren(tokenResult(t("manualGrantReady"), t("manualGrantHelp"), result.manualToken)); else { announce(t("granted")); render(); } } catch (error) { showError(error, card); } }); }
async function submitDeny(request, card) { const trigger = card.querySelector(".button.danger"); await busy(trigger, async () => { try { const result = await api("/api/v1/inbox/deny", post({ receipt: request.receipt, confirm: true })); if (result.manualToken) card.replaceChildren(tokenResult(t("manualDenialReady"), t("manualDenialHelp"), result.manualToken)); else { announce(t("denied")); render(); } } catch (error) { showError(error, card); } }); }

function manualInspectPanel() {
  const input = h("textarea", { required: true }); const output = h("div");
  const form = h("form", { class: "stack-tight", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { const request = await api("/api/v1/inbox/manual-inspect", post({ requestToken: input.value.trim() })); output.replaceChildren(decisionCard(request)); } catch (error) { showError(error, output); } }); } }, field(t("requestToken"), input), h("div", {}, h("button", { class: "button secondary", type: "submit", text: t("inspect") })), output);
  return panel(t("manualInbox"), form);
}

function renderPartners() {
  const pairingArea = h("div", { class: "stack", id: "pairing-area", tabindex: "-1" });
  if (!state.preferences.relay_url) {
    pairingArea.append(h("div", { class: "empty-state" }, h("h2", { text: t("relayPairingRequired") }), h("p", { text: t("relayPairingRequiredBody") }), button(t("openSettings"), () => navigate("settings"))));
  } else if (pairingSession) {
    pairingArea.append(pairingResult(pairingSession, pairingArea));
  } else {
    const create = button(t("createPairing"), async () => { await busy(create, async () => { try { pairingSession = await api("/api/v1/pairing/create", post({})); pairingArea.replaceChildren(pairingResult(pairingSession, pairingArea)); startPairingPolling(pairingArea); pairingArea.focus({ preventScroll: true }); } catch (error) { showError(error, pairingArea); } }); });
    pairingArea.append(h("div", { class: "empty-state" }, h("h2", { text: t("createPairing") }), h("p", { text: t("pairPartnerBody") }), create));
  }
  const content = h("div", { class: "stack" }, pageHeader(t("partnersTitle"), t("partnersIntro")), panel(null, pairingArea), contactsPanel());
  if (pairingSession && !pairingSession.acceptance) queueMicrotask(() => startPairingPolling(pairingArea));
  return content;
}

function pairingResult(session, container) {
  if (session.acceptance) return pairingAcceptance(session.acceptance, container);
  const blobUrl = URL.createObjectURL(new Blob([session.qrSvg], { type: "image/svg+xml" }));
  const qr = h("img", { class: "qr-image", src: blobUrl, alt: t("pairingReady") });
  const releaseQr = () => URL.revokeObjectURL(blobUrl);
  qr.addEventListener("load", releaseQr, { once: true });
  qr.addEventListener("error", releaseQr, { once: true });
  const copy = button(t("copy"), () => copyText(session.pairingCode, copy), "button secondary");
  const status = h("div", { class: "notice pairing-waiting", role: "status" }, h("strong", { text: t("pairingWaiting") }), h("p", { text: t("pairingWaitingBody") }));
  const check = button(t("checkPairing"), () => checkPairingStatus(container), "button secondary");
  const fresh = button(t("newPairing"), () => resetPairing(container), "button quiet");
  return h("div", { class: "stack" }, h("div", { class: "qr-layout" }, qr, h("div", { class: "stack-tight" }, h("h2", { text: t("pairingReady") }), h("p", { class: "muted", text: t("pairingHelp") }), h("span", { class: "small muted", text: t("pairingCode") }), h("output", { class: "pairing-short-code", text: session.pairingCode }), h("div", {}, copy), h("p", { class: "small muted", text: `${t("expires")}: ${formatTime(session.expiresAt)}` }))), status, h("div", { class: "row-wrap" }, check, fresh));
}

function pairingAcceptance(acceptance, container) {
  const confirm = h("input", { type: "checkbox" });
  const importButton = button(t("importContact"), async () => { if (!confirm.checked) return confirm.focus(); await busy(importButton, async () => { try { await api("/api/v1/pairing/import", post({ receipt: acceptance.receipt, confirmFingerprint: true })); announce(t("importedOnly")); pairingSession = null; await loadState(); navigate("partners"); } catch (error) { showError(error, container); } }); });
  return h("div", { class: "pairing-accepted stack" }, h("div", { class: "notice success stack-tight", role: "status" }, h("h2", { text: t("partnerAccepted") }), h("p", { text: t("partnerAcceptedBody") }), h("strong", { text: acceptance.displayName }), h("span", { class: "small muted", text: t("fingerprint") }), h("output", { class: "fingerprint", text: acceptance.fingerprint }), h("label", { class: "checkbox" }, confirm, h("span", { text: t("confirmFingerprint") })), h("div", {}, importButton)));
}

async function checkPairingStatus(container) {
  if (!pairingSession || pairingPollPending) return;
  pairingPollPending = true;
  try {
    const status = await api("/api/v1/pairing/status", post({ receipt: pairingSession.receipt }));
    if (status.status === "accepted") {
      stopPairingPolling();
      pairingSession.acceptance = status;
      container.replaceChildren(pairingAcceptance(status, container));
      container.focus({ preventScroll: true });
      announce(t("partnerAccepted"));
    }
  } catch (error) {
    stopPairingPolling();
    showError(error, container);
  } finally {
    pairingPollPending = false;
  }
}

function startPairingPolling(container) {
  stopPairingPolling();
  if (!pairingSession || pairingSession.acceptance) return;
  pairingTimer = window.setInterval(() => checkPairingStatus(container), 3000);
}

function stopPairingPolling() { if (pairingTimer) window.clearInterval(pairingTimer); pairingTimer = null; }

async function resetPairing(container) {
  stopPairingPolling(); pairingSession = null; container.replaceChildren(); render();
}

function contactsPanel() {
  const active = new Set(state.policy.active.partners); const pending = new Set(state.policy.pending?.policy?.partners || []);
  if (!state.contacts.length) return panel(t("partnersTitle"), h("div", { class: "empty-state" }, h("h3", { text: t("noContacts") }), h("p", { text: t("partnersIntro") })));
  return panel(t("partnersTitle"), h("div", { class: "ruled-list" }, ...state.contacts.map((contact) => { const row = h("div", { class: "ruled-item row-between" }, h("div", {}, h("strong", { text: contact.displayName }), h("p", { class: "muted small", text: contact.publicKey }))); if (active.has(contact.publicKey)) row.append(statusTag(t("authorized"), "good")); else if (pending.has(contact.publicKey)) row.append(statusTag(t("waiting"))); else { const authorize = button(t("authorize"), () => authorizeContact(contact, row), "button secondary"); row.append(authorize); } return row; })));
}

function authorizeContact(contact, row) { row.replaceChildren(h("div", { class: "grow" }, h("h3", { text: t("authorizeTitle") }), h("p", { class: "muted", text: t("authorizeBody") })), button(t("confirmAuthorize"), async (event) => { await busy(event.currentTarget, async () => { try { await api("/api/v1/contacts/authorize", post({ contact: contact.publicKey, confirm: true })); await loadState(); navigate("partners"); } catch (error) { showError(error, row); } }); }), button(t("keepRequest"), () => render(), "button quiet")); }

function renderSettings() {
  return h("div", { class: "stack" }, pageHeader(t("settingsTitle"), t("settingsIntro")), profilePanel(), policyPanel(), relayPanel(), integrationPanel(), securityPanel());
}

function profilePanel() {
  const name = h("input", { value: state.preferences.display_name, required: true, maxlength: 128 });
  const language = h("select", {}, h("option", { value: "en", text: "English", selected: locale === "en" }), h("option", { value: "zh-tw", text: "繁體中文", selected: locale === "zh-TW" }));
  const form = h("form", { class: "stack", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { await api("/api/v1/setup/preferences", post({ displayName: name.value, locale: language.value, relayUrl: state.preferences.relay_url, preferredTransport: state.preferences.preferred_transport })); await loadState(); } catch (error) { showError(error, event.currentTarget); } }); } }, h("div", { class: "split-even" }, field(t("displayName"), name), field(t("language"), language)), h("div", {}, h("button", { class: "button", type: "submit", text: t("saveProfile") })));
  return panel(t("profile"), form);
}

function policyPanel() {
  const policy = state.policy.active; const form = h("form", { class: "stack" });
  const base = h("input", { type: "number", min: 1, value: policy.base_turns, required: true }); const zone = h("input", { value: state.preferences.policy_configured ? policy.time_zone : Intl.DateTimeFormat().resolvedOptions().timeZone, required: true }); const schedule = h("input", { value: policy.max_schedule.join(", "), required: true });
  const requestExpiry = h("input", { type: "number", min: 1, value: policy.request_expiry_secs }); const grantExpiry = h("input", { type: "number", min: 1, value: policy.grant_expiry_secs }); const delay = h("input", { type: "number", min: 1, value: policy.policy_relaxation_delay_secs }); const budget = h("input", { type: "number", min: 1, value: policy.max_requests_per_period });
  const previewArea = h("div");
  form.append(h("div", { class: "split-even" }, field(t("dailyTurns"), base), field(t("timeZone"), zone)), field(t("schedule"), schedule, t("scheduleHint")), h("details", {}, h("summary", { text: t("advanced") }), h("div", { class: "split-even advanced-grid" }, field(t("requestExpiry"), requestExpiry), field(t("grantExpiry"), grantExpiry), field(t("relaxationDelay"), delay), field(t("requestBudget"), budget))), h("div", {}, h("button", { class: "button", type: "submit", text: t("reviewPolicy") })), previewArea);
  form.addEventListener("submit", async (event) => { event.preventDefault(); const submit = form.querySelector('[type="submit"]'); await busy(submit, async () => { try { const preview = await api("/api/v1/policy/preview", post({ baseTurns: Number(base.value), timeZone: zone.value.trim(), maxSchedule: schedule.value.split(",").map((part) => Number(part.trim())).filter(Number.isFinite), requestExpirySecs: Number(requestExpiry.value), grantExpirySecs: Number(grantExpiry.value), policyRelaxationDelaySecs: Number(delay.value), maxRequestsPerPeriod: Number(budget.value) })); previewArea.replaceChildren(policyConfirmation(preview)); } catch (error) { showError(error, previewArea); } }); });
  return panel(t("policy"), form);
}

function policyConfirmation(preview) {
  const apply = button(t("confirmPolicy"), async () => { await busy(apply, async () => { try { await api("/api/v1/policy/apply", post({ previewId: preview.previewId, confirm: true })); await loadState(); } catch (error) { showError(error); } }); });
  const active = state.policy.active;
  const proposed = preview.policy;
  const fields = [
    ["dailyTurns", "base_turns", String],
    ["timeZone", "time_zone", String],
    ["schedule", "max_schedule", (value) => value.join(", ")],
    ["requestExpiry", "request_expiry_secs", String],
    ["grantExpiry", "grant_expiry_secs", String],
    ["relaxationDelay", "policy_relaxation_delay_secs", String],
    ["requestBudget", "max_requests_per_period", String],
  ];
  const changes = fields.filter(([, key]) => JSON.stringify(active[key]) !== JSON.stringify(proposed[key])).map(([label, key, format]) => definition(t(label), `${format(active[key])} → ${format(proposed[key])}`));
  const exactChanges = changes.length ? h("dl", { class: "definition-list policy-diff" }, ...changes) : h("p", { class: "muted", text: t("noPolicyChanges") });
  const boundReceipt = h("details", {}, h("summary", { text: t("securityDetails") }), h("dl", { class: "definition-list" }, definition(t("previewReceipt"), preview.previewId), definition(t("policyId"), state.policyId)));
  return h("div", { class: "notice stack-tight" }, h("h3", { text: t("policyPreview") }), exactChanges, h("p", { text: preview.isRelaxation ? t("relaxationNotice") : t("immediateNotice") }), h("strong", { text: `${t("appliesAt")}: ${formatTime(preview.effectiveAt)}` }), preview.discardsPending ? h("p", { text: t("pendingCleared") }) : null, boundReceipt, h("div", {}, apply));
}

function relayPanel() {
  const url = h("input", { type: "url", value: state.preferences.relay_url || "", placeholder: "https://relay.example/", required: true }); const transport = h("select", {}, h("option", { value: "relay", text: t("relay"), selected: state.preferences.preferred_transport === "relay" }), h("option", { value: "manual", text: t("manual"), selected: state.preferences.preferred_transport === "manual" }));
  const form = h("form", { class: "stack", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { await api("/api/v1/relay/settings", post({ relayUrl: url.value.trim(), preferredTransport: transport.value })); announce(t("relaySettings")); await loadState(); } catch (error) { showError(error, event.currentTarget); } }); } }, field(t("relayUrl"), url, t("relaySafety")), field(t("preferredTransport"), transport), h("div", {}, h("button", { class: "button", type: "submit", text: t("saveRelay") })));
  return panel(t("relaySettings"), form);
}

function integrationPanel() {
  const agent = h("select", {}, h("option", { value: "codex", text: "Codex" }), h("option", { value: "claude", text: "Claude" })); const previewArea = h("div");
  const preview = button(t("previewIntegration"), async () => { await busy(preview, async () => { try { const plan = await api("/api/v1/integrations/plan", post({ agent: agent.value })); previewArea.replaceChildren(integrationConfirmation(plan)); } catch (error) { showError(error, previewArea); } }); });
  const installed = state.preferences.integrations.map((item) => h("div", { class: "ruled-item row-between" }, h("strong", { text: item.agent === "codex" ? "Codex" : "Claude" }), h("div", {}, statusTag(t("installed"), "good"), h("p", { class: "small muted", text: `${t("lastPing")}: ${formatTime(item.last_ping_at)}` }))));
  return panel(t("integrations"), h("div", { class: "stack" }, installed.length ? h("div", { class: "ruled-list" }, ...installed) : null, field(t("agent"), agent), h("div", {}, preview), previewArea));
}

function integrationConfirmation(plan) {
  const apply = button(t("applyIntegration"), async () => { await busy(apply, async () => { try { await api("/api/v1/integrations/apply", post({ agent: plan.agent, previewHash: plan.previewHash, confirm: true })); announce(t("installed")); await loadState(); } catch (error) { showError(error); } }); });
  return h("div", { class: "panel stack-tight" }, h("h3", { text: t("integrationPreview") }), h("div", { class: "definition-list" }, definition(t("configPath"), plan.configPath), definition(t("previewHash"), plan.previewHash), definition("Version", plan.agentVersion)), plan.agent === "codex" ? h("div", { class: "notice" }, h("p", { text: t("codexApproval") })) : null, h("details", {}, h("summary", { text: t("securityDetails") }), h("pre", { text: JSON.stringify(plan.after, null, 2) })), h("div", {}, apply));
}

function securityPanel() { return panel(t("securityDetails"), securityDetails([[t("publicKey"), state.identity.publicKey], [t("policyId"), policyIdentifier()], [t("timeZone"), state.policy.active.time_zone], ["Relay", state.preferences.relay_url || t("manual")]])); }
function policyIdentifier() { return state.policyId; }
function securityDetails(rows) { return h("details", {}, h("summary", { text: t("securityDetails") }), h("dl", { class: "definition-list" }, ...rows.map(([term, value]) => definition(term, value))), h("p", { class: "small muted", text: t("relayVisibility") })); }

function renderSetup() {
  const complete = [Boolean(state.preferences.display_name), state.readiness.policy, state.readiness.partner, state.readiness.hookPing]; const current = complete.findIndex((value) => !value); const step = current < 0 ? 4 : current;
  const progress = h("div", { class: "setup-progress", role: "list", "aria-label": t("setupTitle") }, ...["setupProfile", "setupPolicy", "setupPartner", "setupIntegration"].map((label, index) => {
    const status = complete[index] ? "complete" : index === step ? "current" : "";
    const stateLabel = status ? t(status === "complete" ? "stepComplete" : "stepCurrent") : "";
    return h("div", { class: `setup-step ${status}`, role: "listitem", "aria-current": status === "current" ? "step" : null, "aria-label": stateLabel ? `${t(label)}, ${stateLabel}` : t(label) }, h("span", { class: "step-marker", "aria-hidden": "true", text: complete[index] ? "" : String(index + 1) }), h("span", { text: t(label) }));
  }));
  let body;
  if (step === 0) body = setupProfileStep(); else if (step === 1) body = policyPanel(); else if (step === 2) body = h("div", { class: "stack" }, h("p", { class: "muted", text: t("pairPartnerBody") }), button(t("openPartners"), () => navigate("partners")), contactsPanel()); else if (step === 3) body = h("div", { class: "stack" }, h("p", { class: "muted", text: t("installIntegrationBody") }), integrationPanel()); else body = h("div", { class: "panel panel-raised stack" }, h("h2", { text: t("setupComplete") }), h("p", { text: t("setupCompleteBody") }), button(t("navHome"), () => navigate("home")));
  return h("div", { class: "stack" }, pageHeader(t("setupTitle"), t("setupIntro")), h("div", { class: "setup-layout" }, progress, h("div", { class: "stack" }, body, h("div", { class: "notice success" }, h("strong", { text: t("localOnly") }), h("p", { text: t("localOnlyBody") })))));
}

function setupProfileStep() {
  const name = h("input", { required: true, maxlength: 128, autofocus: true }); const language = h("select", {}, h("option", { value: "zh-tw", text: "繁體中文", selected: locale === "zh-TW" }), h("option", { value: "en", text: "English", selected: locale === "en" }));
  const form = h("form", { class: "panel stack", onsubmit: async (event) => { event.preventDefault(); const submit = event.currentTarget.querySelector("button"); await busy(submit, async () => { try { await api("/api/v1/setup/preferences", post({ displayName: name.value.trim(), locale: language.value, relayUrl: null, preferredTransport: "manual" })); await loadState(); } catch (error) { showError(error, event.currentTarget); } }); } }, h("h2", { text: t("setupProfileTitle") }), field(t("displayName"), name), field(t("language"), language), h("div", {}, h("button", { class: "button", type: "submit", text: t("next") })));
  return form;
}

function post(body) { return { method: "POST", body: JSON.stringify(body) }; }

for (const languageButton of languageButtons) languageButton.addEventListener("click", async () => {
  locale = locale === "en" ? "zh-TW" : "en"; document.documentElement.lang = locale;
  if (state?.preferences?.display_name) { try { await api("/api/v1/setup/preferences", post({ displayName: state.preferences.display_name, locale: locale === "zh-TW" ? "zh-tw" : "en", relayUrl: state.preferences.relay_url, preferredTransport: state.preferences.preferred_transport })); await loadState(); } catch (error) { showError(error); } } else render();
});

window.addEventListener("hashchange", () => { const target = location.hash.slice(1); if (NAV.some(([name]) => name === target)) navigate(target); });
window.addEventListener("beforeunload", stopPairingPolling);

view.replaceChildren(h("p", { class: "muted", text: t("loading") }));
loadState().catch((error) => { view.setAttribute("aria-busy", "false"); view.replaceChildren(h("div", { class: "panel error-boundary" }, h("h1", { text: "Breaker" }), h("p", { text: errorMessage(error) }), button(t("retry"), () => location.reload()))); });
