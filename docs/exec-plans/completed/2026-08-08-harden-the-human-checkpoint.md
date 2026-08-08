# Breaker — 安全修補與 partner 體驗強化

## Context

Breaker 是一個「社交斷路器」：coding agent 的每日 turn 額度用完後，必須由一位人類 partner 以 Ed25519 簽出 grant 才能繼續。整個產品的價值建立在一件事上——**那個人類檢查點不可被繞過、而且人類看到的資訊必須是真的**。

我在 review 中實測出三類問題，這份計畫處理它們，並補上讓「人類判斷」真正能運作的缺件：

1. **本機 partner console 可被任意網頁 CSRF**（已實測成功簽出 grant）。這破的正是產品唯一要保護的東西。
2. **relay 未驗證即可讀取任何人的行為紀錄**——只要知道公鑰（一個設計上就要公開的值），就能列出對方每天幾點撞牆、要了幾輪、被批准還是被拒絕。對一個以強迫性使用為題的工具，這是最敏感的資料。
3. **README 記載的指令有一部分不存在**（`inbox`、`grant <n>`、`request --send`），評審或使用者照著打會全錯。
4. **協定完全不承載人類語境**——partner 只看得到一串 `brpk_4jzu…`、輪次、上限。但產品的論點是 partner 會問「你到底想做什麼」。
5. **單一 partner 無 break-glass**——partner 出國或掉私鑰，使用者被鎖 24 小時。
6. **輪次計數漏洞**（已實測）——`[20,10,5]` 兩輪可拿到 40 turns。多 partner 會讓「換人再問」的成本降到近乎零，使這個洞更嚴重。

預期成果：修補後，惡意網頁與惡意 relay 都無法偽造或竄改人類檢查點；partner 能看到「誰、為什麼、要多少」；使用者可預先設定 2-3 位 partner；README 與實際 CLI 一致；README 有實際 UI 截圖。

---

## 已確認的設計決策

| 決策 | 選擇 | 理由 |
|---|---|---|
| 多 partner 定址 | 請求指定**單一** partner（`--to`） | CBOR 定長 tuple 不變、relay 與 D1 完全不動。partner 未回應時，請求 10 分鐘後過期，或用 `breaker deny <自己的 token>` 立即取消改寄他人 |
| 輪次計數 | 兌換推進 + `redeem_grant` 比對已兌換數 | 見下方「輪次修法」——這是唯一能同時擋住超額堆疊又不懲罰「換人再問」的修法 |
| relay 測試 | 加 `node --test` + Rust↔TS golden vectors | relay 有一份手寫 CBOR reader，這次要動 arity 又要加簽章驗證，零測試不可接受 |
| `reason` 隱私 | 明文 + 文件警告 + 輸入淨化 | 加密給 partner 需引入 X25519 金鑰協商，是這批裡最大的一塊新工程，另行處理 |

### 輪次修法（取代 plan agent 的提議）

Plan agent 提議「輪次改由建立請求推進」。**不採用**：那會讓「alice 沒回應 → 改寄 bob」吃掉一輪（上限 20→10），直接抵消多 partner 的可用性價值。

改採：

1. `redeem_grant` 新增檢查 `grant.payload.grant_index == store.next_grant_index(period_start)`（當前已兌換數），不符回傳新的 `GrantRoundMismatch`。
   驗算 `[20,10,5]`：請求 1（index 0）獲批 20 不兌換 → 過期 → 請求 2 仍是 index 0、獲批 20 → 兌換 grant 1（0 == 0 ✓，已兌換數變 1）→ 兌換 grant 2（0 ≠ 1 ✗ 拒絕）。總計 20，非 40。
2. 新增 policy 欄位 `max_requests_per_period: u32`（預設 10，`validate()` 要求 `> 0` 且 `>= max_schedule.len()`）收斂「無限重問」。上限必須大於 partner 人數，否則試完所有人就被鎖死。
3. 未獲回應的重問仍然**免費**（index 不變、上限不變），多 partner 的改寄路徑完好。

---

## 執行步驟

每一步結束時 `cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`pnpm typecheck` 都必須是綠的。

### Step 1 — relay 先行：接受 request v1+v2、簽章驗證讀取、移除萬用 CORS

`src/protocol.ts`
- `RequestPayload` 加 `reason: string`。
- 把 `readArray(length)` 拆成 `readArrayHeader(): number` + `readValues(n)`，`readArray` 保留為薄包裝，讓 `decodeGrantToken`（:128，維持 arity 11）完全不動。
- `decodeRequestToken`（:101-123）讀 header 後只接受 11 或 12；`reason = count === 12 ? text(values, 11) : ""`；並釘住 version↔arity（12 元素必須 `version === 2`，11 元素必須 `version === 1`）。**必須同時接受兩版**，否則 relay 與 CLI 之間會出現全數拒絕的部署空窗。
- `readValue`（:340-358）目前對 major type 0 與 3 都回 `{number, text}`，所以 reason 欄位放一個整數會被解成 `""`——relay 會收下 Rust 端會拒絕的 token。改回傳 `{major, number, text}` 並加 `text(values, i)` / `uint(values, i)` 於型別不符時拋錯。
- `validateReason()`：可為空、UTF-8 位元組上限 4096、拒絕控制字元與 Unicode bidi override（`\t` `\n` 例外）。**不要**走 `validateTextFields`（:184-190 會拒絕空字串）。
- 新增 `encodeRelayReadMessage(scope, subject, timestamp: string)`，scope 為 `"INBOX" | "SYNC" | "REQUEST"`，格式 `BRRELAY1-${scope}:${subject}:${timestamp}`。`timestamp` 必須是**原始字串**，不可重新序列化數字。
- **刪除死碼**：`encodeGrantToken`、`encodeGrantPayload`、`encodeCborArray`（含 :277 那個寫死的 `0x8b`）、`encodeUnsigned`、`encodeText`、`encodeLength`、`concat`、`bytesToBase64Url`。已確認 `src/index.ts` 完全沒用到。`0x8b` 是 arity 一改就會靜默壞掉的地雷，而且 relay 不該內建鑄造 grant 的機具。

`src/index.ts`
- 新增 `authorizeRead(request, scope, subject, keys[])`：從 **header** 讀 `X-Breaker-Timestamp` 與 `X-Breaker-Signature`（**不放 query string**——簽章會落進 Cloudflare 請求日誌，等於延長重放窗口；沒有瀏覽器直連 relay，所以用 header 零成本）。時間戳以 `/^\d{1,15}$/` 嚴格驗證後，檢查 `Math.abs(now - ts) <= 120`，錯誤訊息必須點名時鐘。
- 掛到 `/api/inbox`（signer = partner）、`/api/sync`（signer = requester）、`GET /api/requests/:id`（signer = row.partner 或 row.requester）。
- **把過期掃描移到授權之後**：`listRequests`（:130-133）目前在任何驗證前就跑全表 `UPDATE`，是一個未驗證的 D1 寫入原語。移到授權後並加上 `AND ${column} = ?` 限縮。
- `corsResponse`（:317-328）改名 `secureResponse`，**移除三個 `Access-Control-*` header**，保留 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`。`OPTIONS`（:43）改回 `405` + `Allow: GET, POST`。這一步砍掉「任意網頁在背景枚舉他人行為」的路徑；簽章才是修 relay 讀取的主體，兩者針對不同攻擊者，缺一不可。
- INSERT 欄位表（:93-114）加 `reason`；`requestView`（:264-284）加 `reason: row.reason ?? ""`。
- `/api/health`（:61）加 `relayApi: 2`，讓未來的 CLI 能偵測版本落差而非收到不明的 401。

`migrations/0002_request_reason.sql`（新檔，勿改 0001）
```sql
ALTER TABLE relay_requests ADD COLUMN reason TEXT NOT NULL DEFAULT '';
```

**部署順序：`pnpm d1:migrate:remote` → `pnpm deploy` → 才發佈新 CLI。** 舊 CLI 打新 relay 沒問題（多送的 header 會被忽略前提是先部署 CLI 的簽章能力，見 Step 6 註記）；新 CLI 打舊 relay 會在 `readArray(11)` 爆掉。

### Step 2 — relay 測試框架 + golden vectors

- `package.json` 加 `"test": "node --test src/"`（Node 24 原生型別剝離，零新依賴）。若 Node WebCrypto 的 Ed25519 不可用，簽章相關斷言以 `t.skip` 降級，CBOR 解碼測試仍必須執行。
- `src/protocol.test.ts`：v1 token 解碼、v2 含 reason 解碼、12 元素卻宣稱 v1 應拒絕、reason 放整數應拒絕、超長 reason 應拒絕、控制字元應拒絕、`encodeRelayReadMessage` 位元組對照。
- `tests/vectors/{request-v1,request-v2,grant-v1,relay-read}.json`：Rust 端測試產生並斷言、TS 端測試消費並斷言。這正好結清 `docs/exec-plans/tech-debt-tracker.md` 第 1 項。
- `.github/workflows/ci.yml` 的 `relay` job 加 `pnpm test`。

### Step 3 — Rust 協定：request v2 + reason

`crates/breaker-core/src/protocol.rs`
- `REQUEST_VERSION = 2`、`GRANT_VERSION = 1`（**grant 維持 arity 11 不動**：reason 已透過 `redeem_grant` 的本地請求比對 lib.rs:190-197 傳遞性綁定，回聲一份只會製造無人可仲裁的分歧）。
- `RequestPayload` 尾端加 `#[serde(default)] pub reason: String`。`#[serde(default)]` 是必要的，不是裝飾——這個 struct 同時是 CLI 反序列化 relay JSON 的 DTO（web.rs:12-20），少了它對未升級的 relay 會直接壞掉。
- `RequestSpec` 加 `reason`。wire struct 改為 `RequestWireV1{,Owned}`（11）+ `RequestWireV2{,Owned}`（12，reason 置尾，讓 0..10 位置在兩版間完全相同）。
- `encode_request_payload` 依 `payload.version` 分派；`decode_request_payload` 先試 v2、退回 v1，並釘住 version↔arity。**注意：兩邊解碼器都在檢查 version 之前就讀定長陣列，所以單純 bump version 無效，必須先以陣列長度分派。**
- `Request::create` 改回傳 `Result<Self>`：目前 protocol.rs:141 的 `.expect(...)` 在加入 reason 驗證後會變成可觸發的 panic。呼叫點：lib.rs:110、lib.rs:234、lib.rs:348。
- 補 Rust 端文字驗證（目前完全沒有，與 TS 的 4096 上限分歧）：`validate_text` / `validate_reason`，兩側一律以 **UTF-8 位元組**計數。
- reason 淨化：拒絕 C0/C1 控制字元（`\n` `\t` 除外）與 Unicode bidi override（U+202A–U+202E、U+2066–U+2069）。U+202E 能讓顯示文字讀起來與實際簽署內容相反，這是對「人類據以決策的那段字」的直接攻擊。

`crates/breaker-core/src/error.rs` 加 `ReasonTooLong`、`InvalidReason`、`InvalidTextField`、`GrantRoundMismatch`、`RequestBudgetExhausted`、`PartnerSelectionRequired`、`UnknownPartner`、`PartnerAlreadyConfigured`。

`lib.rs` 引入 `RequestOptions { reason: String, partner: Option<PublicKeyText> }`，`create_request(&self, options: RequestOptions, now: u64)`——一次改完簽名，Step 5 的 `--to` 不必再動。

### Step 4 — contacts.toml（本機暱稱）

新檔 `crates/breaker-core/src/contacts.rs`，比照 `IdentityFile` 的版本化檔案慣例（crypto.rs:11,19-24,73-78）：
```rust
pub struct Contact  { pub nickname: String, pub public_key: PublicKeyText }
pub struct Contacts { pub version: u32, #[serde(default)] pub contacts: Vec<Contact> }
```
- `nickname_for` / `public_key_for`（大小寫不敏感）/ `resolve` / `upsert` / `remove` / `label`（`"alice (brpk_4jzu…9xQ)"`）。
- `validate_nickname`：非空、≤64 字元、無控制字元、無前後空白、**不得以 `brpk_` 開頭**（否則 `--to` 解析有歧義）。
- 檔案不存在 = 空集合，不是錯誤（與 identity/policy 不同）。
- **暱稱絕不進入 `Policy::id()`、絕不送到 relay。** 改名不得使流通中的請求失效。寫進 `docs/SECURITY.md` 的 Trust Boundaries。

原子寫入：`crypto.rs:135-157` 的 `write_private_file`（tmp + `0600` + `sync_all` + rename）改為 `pub(crate)`，contacts 使用它。**順手把 `store.rs:111-121` 的 `save_policy_state` 也換過去**——它目前用 `fs::write` + rename，沒有 fsync 也沒有權限設定，違反 `docs/RELIABILITY.md` 的「中斷的寫入不得損毀狀態」，且就在這次的影響範圍內。

### Step 5 — 多 partner

`crates/breaker-core/src/policy.rs`
- `partner_public_key: Option<_>` → `#[serde(default)] partners: Vec<PublicKeyText>`，`MAX_PARTNERS = 8`。
- 新增 `max_requests_per_period: u32`（預設 10）。
- **鬆綁判定**（這是最容易寫錯的地方）：
  ```rust
  fn partners_relaxed(&self, old: &Self) -> bool {
      if old.partners.is_empty() { return false; }            // bootstrap 立即
      if self.partners.is_empty() { return true; }             // 清空必須延遲
      self.partners.iter().any(|p| !old.partners.contains(p))  // 新增任何人 = 鬆綁
  }
  ```
  第二行不可省略。若「移除」無條件立即生效，就能「清空（立即）→ 加新人（bootstrap 立即）」，24 小時的換人延遲兩道指令就蒸發。有了它，移除在**至少留一人**時立即生效（這就是掉私鑰時的 break-glass），清空則延遲——與現行 `Some(A) → None` 行為一致。
- `Policy::id()`（:83-103）：`PolicyWire` 第 6 欄改 `&[&str]`，並在 `id()` 內排序去重（不是只在寫入時），這樣手改過的 `policy.toml` 順序不同也得到同一個 id。另加 `Policy::normalized()` 在 `schedule()` 開頭呼叫，讓磁碟內容與雜湊輸入一致。
- `max_requests_per_period` 變大 = 鬆綁。

`lib.rs`
- `set_partner` 移除，改 `add_partner` / `remove_partner` / `partners` / `resolve_partner`。
- `create_request` 選人：`options.partner` 指定則須在 `policy.partners` 內；未指定時 0 人 → `PartnerNotConfigured`、1 人 → 隱含、多人 → `PartnerSelectionRequired` 並列出可選對象。**不設預設 partner**：預設會把這次要消除的單點故障原封不動裝回來，而且它若進 `Policy` 就得回答「換預設 partner 算不算鬆綁」這個沒有自然答案的問題。
- `redeem_grant`（:170-172）改成 `policy.partners.iter().any(...)`，並加入 Step 0 決策的 `grant_index == next_grant_index` 檢查。
- `create_request` 加入 `max_requests_per_period` 上限檢查。

`store.rs` — `load_policy_state` 加遷移墊片，**必須與欄位改名同一個 commit**：
```rust
let mut document: toml::Value = toml::from_str(&content)?;
migrate_policy_document(&mut document);   // active 與 pending.policy 都要處理
let state: PolicyState = document.try_into()?;
```
把 `partner_public_key = "brpk_…"` 轉成 `partners = ["brpk_…"]`。少了它，`#[serde(default)]` 會讓舊檔**靜默載入成零個 partner**，使用者只會看到令人費解的 `PartnerNotConfigured`。

`PolicyState::schedule`（policy.rs:157-158）目前在任何立即變更時無聲丟棄 pending。多 partner 之後這會變成日常踩雷（「我昨天加了 bob，他從沒出現」）。至少要回報並由 CLI 印出 `Discarded a pending policy change scheduled for <ts>.`；完整的 re-base 設計記入 tech-debt-tracker。

### Step 6 — CLI 對齊 README

`Cargo.toml`（workspace + cli）：`clap` 加 `env` feature（已確認 `env = []`，無傳遞依賴，`Cargo.lock` 不變，`--locked` CI 維持綠）。

`main.rs`
- `RelayArgs { #[arg(long, env = "BREAKER_RELAY", default_value = "http://127.0.0.1:8787")] relay: String }`，以 `#[command(flatten)]` 掛到 `Request`/`Sync`/`Web`/`Inbox`。`Request` 的 `send` 改成 `bool`。這讓 README.md:359-363 的 `breaker request --send` 成立。
- 新增 `Inbox { relay, #[arg(long)] all: bool }`（README.md:365-369）。
- `partner add <key> --name <nickname>` / `partner remove <needle>` / `partner list`（`show` 保留為 alias）；`contact add/remove/list`。
- `request --to <nickname|key> --reason <text>`。
- `resolve_request_argument(argument)`：`BRREQ1-` 開頭原樣回傳；純數字 → 查 inbox 快取；其他原樣回傳交給解碼器報錯。套用到 `grant`/`inspect`/`deny`（README.md:371-375 的 `breaker grant 1 --turns 10`）。
- `format_duration()` 讓 `inspect`/`inbox` 印出 README.md:168 承諾的 `Expires in: 8m 32s`。
- 索引解析時對 stderr 印出從**本地解碼**得到的確認行：`Resolved #1 → alice (brpk_4jzu…) · round 2 · up to 10 turns · "重構 CBOR 層"`。

`store.rs` 新增資料表（`CREATE TABLE IF NOT EXISTS` 對新表安全；**本計畫不對任何既有表加欄位**——reason 由儲存的 token 解碼取得）：
```sql
CREATE TABLE IF NOT EXISTS inbox_cache (
    partner TEXT NOT NULL, position INTEGER NOT NULL,
    request_id TEXT NOT NULL, token TEXT NOT NULL, fetched_at INTEGER NOT NULL,
    PRIMARY KEY (partner, position)
);
```
以 `partner`（列表當下的自身身分）為鍵，避免 `--home` 切換時交叉解析。`replace_inbox_cache` 用 `TransactionBehavior::Immediate` 做 DELETE+INSERT，比照 `consume_turn`。

**索引解析的兩個正確性要求**（這是這個設計存在的理由）：
1. 索引一律解析自「上一次 `breaker inbox` 寫下的快照」，**絕不在 grant 當下重新抓取**。否則兩次呼叫之間新到的請求會位移索引，partner 會核准到錯的請求。
2. 快取中的 token 在使用時重新驗簽（`grant_request` → `inspect_request` 會驗簽章、驗過期、驗 partner 相符），所以被竄改的快取列最多只能導致驗證失敗，不可能產生給錯人的有效 grant。

`web.rs` 加 `fetch_inbox()`：逐筆**本地解碼+驗簽**、要求 `payload.partner == 自身公鑰`、依 `issued_at` 遞增**本地排序**（索引 1 = 最快過期者，順序不依賴 relay 的 `ORDER BY`），驗證失敗者跳過並警告而非中斷整份列表。

### Step 7 — 本機 console 安全修補（CSRF + 只渲染已驗證資料）

這一步的三件事必須一起上：session token 的價值取決於沒有 XSS，而 XSS 的來源正是未驗證的 relay 資料。

`crates/breaker-core/src/crypto.rs:129` — `random_id` 改 `pub`，由 `lib.rs:7` 匯出。

`crates/breaker-cli/src/web.rs` — 引入 `Console` 結構持有 `identity`、`relay`、`session`、預先代換好的 `index_html`、`allowed_hosts`/`allowed_origins`、以及 `tokens: Mutex<HashMap<String, String>>`。

**四道檢查**（抽成純函式以便單元測試，不需開 socket）：

| 檢查 | 範圍 | 理由 |
|---|---|---|
| `Host` 允許清單 | **所有路由，含靜態資源** | DNS rebinding 防線。攻擊者用短 TTL 把 `evil.example` 指向 127.0.0.1 後即與 console 同源，可直接讀出 HTML 裡的 session token。只驗 Origin 擋得住寫入卻擋不住 token 外洩；`GET /` 就擋掉才是根治。需正規化：轉小寫、去掉主機名尾端的 `.`（`localhost.:8788` 是真實手法）。缺 `Host` 一律拒絕 |
| `Origin` 允許清單 | `/api/*` | 有 `Origin` 時必須完全相符；缺席則放行（瀏覽器對跨源 fetch 與跨站表單一律附帶 Origin，缺席代表不是跨站瀏覽器情境）。`Origin: null`（sandboxed iframe / `file://`）不在清單內因此被拒，這是正確的。`127.0.0.1:8788` 與 `localhost:8788` 是不同源，兩個都要列 |
| `X-Breaker-Session` 自訂 header | `/api/*`，**含 GET** | 自訂 header 不在 CORS safelist，跨源會觸發 preflight，而我們的 `OPTIONS` 不回任何 `Access-Control-*`，preflight 失敗即真正請求不會發出。同源 fetch 從不 preflight，真實 UI 零成本。用 constant-time 比較。GET `/api/state` 也要擋——Step 1 之後它會讓 CLI **簽名**一則 relay 讀取訊息，開著等於送出一個強制簽名的 oracle |
| `Content-Type: application/json` | 所有 POST | 獨立擋掉我實測的那一發（`text/plain` 在 safelist 內、`application/json` 不在），也擋掉所有 HTML 表單 CSRF |

- session token 以 `random_id` 產生（32 bytes），在 `Console::new` 中**一次性**代換進 `INDEX_HTML` 的 `<meta name="breaker-session" content="__BREAKER_SESSION__">`。**不要**另開 `/api/session` 端點：那讓「秘密的傳遞」與「有權持有它的文件」脫鉤，且完全依賴瀏覽器不讓跨源讀 body——只要未來有人補一行 `Access-Control-Allow-Origin: *`（relay 上原本就有這行）整道防線就無聲消失。token 絕不寫入磁碟、不印到 stdout、不放進 URL。
- `OPTIONS` 加明確 arm 回 `405` + `Allow: GET, POST`，並加註解寫明**此 server 永遠不得加上任何 `Access-Control-*` header**。
- 回應統一附加 `Cache-Control: no-store`（HTML 現在帶秘密）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`。`frame-ancestors` 擋 clickjacking（把 console 嵌進 iframe 誘導 partner 點 Grant，是繞過 CSRF token 的另一條路）；`script-src 'self'` 是 XSS 的兜底。
- 拒絕時回 `403` + 簡短 JSON，不要走 `respond_error`（它寫死 500）。
- `--listen` 若不是 loopback，啟動時大聲警告：session token 會對整個區網可讀。

**只渲染本地驗證過的資料**：
- `lib.rs` 加 `pub fn verify_request(&self, token: &str) -> Result<Request>`（解碼+驗簽、**不檢查過期**），`inspect_request` 重構為呼叫它再加過期檢查。console 需要顯示已過期的歷史，靜默隱藏本身就是 relay 可控的行為。
- `RelayRequest` **刪掉 `payload` 欄位**並改名 `RelayEnvelope`（serde 預設忽略未知欄位，所以移除後 relay 的 payload JSON 根本不會被解析——比「解析後丟棄」在結構上更強）。只保留 `id`（僅供參考）、`token`（唯一有效載荷）、`status`（僅供參考）、`grant_token`。
- `local_state` 改為逐筆 `verify_request`，`id` 取自 `request.payload.request_id` 而**非** relay 給的 `id`，過期狀態本地推導，`granted` 只在 grant token 本地驗簽通過且 `issuer == 自身公鑰`、`request_id` 相符、`turns <= max_turns` 時才認定。無法驗證的項目要在 UI 上**顯示出來**而非靜默丟棄——「relay 送來 3 筆我無法驗證的項目」正是 partner 該看到的訊號。
- **關掉 display/sign 的 TOCTOU（這是重點）**：目前 `web.rs:166-167` 用 URL 路徑上的 `request_id` 去 relay 重抓 token 再簽。惡意 relay 可以在 inbox 把請求 A 標成 `id: "B"`，或在 `GET /api/requests/A` 回傳 B 的 token——兩種都會讓 partner 簽出一份他從未看過的請求，且上限由 B 決定。**單純驗簽無法修這個。** 改為：`local_state` 把剛才渲染過的 token 整批寫入 `console.tokens`，grant 時只從這份快取取用：
  ```rust
  let token = console.tokens.lock()?.get(request_id).cloned()
      .ok_or_else(|| BreakerError::Relay(
          "that request is not in the last inbox you loaded; refresh and try again".to_owned()))?;
  ```
  這同時省掉一次 relay 往返，並讓「所見即所簽」成為結構性保證而非事後檢查。`deny` 同樣要求 id 存在於快取中。
- `sync()`（web.rs:74）印的是 relay 的 `request.id`，改印已驗證 grant 的 `grant.payload.request_id`。

`crates/breaker-cli/web/app.js`
- **把 `innerHTML` 模板（:35-48）整段換成 `createElement` + `textContent`。** 這是必要的：`:39` 的 `payload.grant_index + 1` 與 `:41` 的 `payload.max_turns` 目前**沒有經過 `escapeHtml`**，惡意 relay 回一個字串型的 `max_turns` 就能在 console 同源執行 script，進而讀走 session token——CSRF 修補會被整個抵消。
- 兩處 fetch 加 `X-Breaker-Session`。
- Grant/Deny 按鈕由本地推導的 `state` 驅動，不看 relay 的 `status`；turns 輸入上限鎖到**已驗證的** `max_turns`。
- 新增 requester 暱稱、reason（`white-space: pre-wrap`、`dir="auto"`）、未驗證項目與警告橫幅的渲染；`style.css` 補對應樣式。

`crates/breaker-cli/src/web.rs` 的 relay 讀取簽名：加 `signed_read_headers(identity, scope, subject, issued_at)`，供 `local_state`、`sync`、以及若保留的 `GET /api/requests/:id` 使用。把 deny 訊息字串（web.rs:176）抽成單一 `fn relay_deny_message()`，與 `src/protocol.ts:53` 以 golden vector 釘住——目前這兩個字面值之間毫無約束。

### Step 8 — README 截圖

工具已確認在本機可用、零安裝：Playwright Python 1.61.0 於 `/Users/jacoblincool/.pyenv/versions/3.11.1/bin/python`，chromium rev 1228 已快取（注意 pyenv shim 指向 3.10.9 會失敗，要用絕對路徑）。

1. 在 scratchpad 寫一支臨時 mock relay，提供 2-3 筆合理的 pending 請求（含暱稱、reason、不同輪次與上限）。示範資料沿用 README 既有的 Alice/Jacob 命名，內容為本專案自身 UI 的說明，不涉及冒用任何真實組織或個人。
2. 跑 `breaker web --relay http://127.0.0.1:9999`。
3. Playwright chromium 截圖，viewport 1280×800、`device_scale_factor=2`、`full_page=True`，輸出 `docs/assets/partner-inbox.png`。
4. 嵌入 README 的 V2 章節（約 :391-411），並在 `.gitignore` 確認 `docs/assets/` 不被忽略。

### Step 9 — 文件

- `README.md`：V1 章節（:353-388）改成真實指令；policy TOML 範例（:210-228）**目前與實際 serde 形狀完全不符**（真實形狀是扁平的 `version/base_turns/period/grant_step/max_schedule/partners/...`，秒數是整數不是 `"10m"`），一併修正；partner 相關敘述改多人（:23, :203, :249, :294-300, :485-489）；加 `--reason`、`--to`、`inbox`、`BREAKER_RELAY`；加 relay 營運者可見 reason 的警告；加「被鎖死時的逃生門」段落（`--home <dir>` 與手改 TOML）。
- `docs/SECURITY.md`：本機 console 的信任邊界（Host/Origin/session token/CSP）、relay 讀取需簽章、console 只渲染本地驗證過的資料、暱稱純本地不外送、reason 對 relay 營運者可見。
- `ARCHITECTURE.md:37`：說明無狀態是「為何接受 ±120 秒窗內的重放」的原因。
- `docs/QUALITY_SCORE.md`：golden vectors 與 relay 測試已補，更新評級與證據。
- `docs/exec-plans/tech-debt-tracker.md`：第 1 項（golden vectors）結案；新增「policy 編輯與 pending 鬆綁無法並存」、「deny 簽章無時間戳因此可永久重放」、「reason 明文存於第三方 D1，加密給 partner 待辦」。
- `docs/exec-plans/active/` 依 `docs/PLANS.md` 慣例放一份本次計畫。

---

## 驗證

**自動化**（每步都要綠）
```
cargo test --workspace
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
pnpm typecheck && pnpm test
```

新增測試：
- `check_console_auth` 表格測試：缺 header、錯 token、`Origin: null`、`Origin: https://evil.example`、`Content-Type: text/plain`、無 Origin + 正確 token、真實 UI 形狀。`check_host` 對 `evil.example:8788`、`localhost.:8788`、`LOCALHOST:8788`。
- `verified_view`：手工構造一個 envelope，其 relay JSON 宣稱 `max_turns: 999` 而 token 簽的是 5，斷言顯示 5；竄改簽章、partner 不符皆須拒絕。
- 整合測試：以臨時埠啟動 tiny_http，用 `ureq` 送 `Content-Type: text/plain` 且無 session header 的 POST，斷言 403；`OPTIONS` 回 405 且無任何 `Access-Control-*`。
- 輪次：`[20,10,5]` 的堆疊情境斷言總計為 20 而非 40；未獲回應的重問不消耗輪次；`max_requests_per_period` 觸頂。
- policy：`policy_id_is_order_and_duplicate_independent`、`adding_a_second_partner_is_delayed`、`removing_one_of_two_partners_is_immediate`、**`clearing_the_last_partner_is_delayed`**（漏洞回歸測試）、`request_requires_to_when_several_partners`、`migrates_legacy_partner_public_key`。
- inbox：`inbox` 寫入 N 筆快取後，即使 relay 新到一筆請求，`grant <n>` 仍解析到同一個請求（防位移回歸測試）。
- contacts：暱稱往返、`brpk_` 開頭的暱稱被拒、大小寫衝突、檔案不存在得到空集合。

**手動端到端**（兩個 `--home`，比照我 review 時跑過的流程）
1. A/B `init` → `partner add` 兩人並命名 → `policy set` 小額度 → `consume` 至耗盡。
2. `request --to alice --reason "…"` → B `inbox` 看到暱稱與 reason → `grant 1 --turns N` → A `sync` → `status`。
3. 重放同一 grant 應拒絕；超額 grant 應拒絕；堆疊兩張 index 0 的 grant 第二張應拒絕。
4. `breaker web` 啟動後，**重跑我 review 時的 CSRF PoC**：
   ```
   curl -X POST "http://127.0.0.1:8788/api/requests/$RID/grant" \
     -H "Content-Type: text/plain;charset=UTF-8" -H "Origin: https://evil.example" --data '{"turns":2}'
   ```
   必須得到 403，且 mock relay 不得收到任何 grant。同時確認瀏覽器開 `http://127.0.0.1:8788` 時 UI 完全正常。
5. 未帶簽章直接 `curl` relay 的 `/api/inbox?partner=<pubkey>` 必須得到 403；帶正確簽章則成功；時間戳偏移 200 秒必須失敗且錯誤訊息點名時鐘。
6. 惡意 relay 情境：讓 mock relay 回傳與 token 不符的 `payload.max_turns` 與 `id`，確認 console 顯示的是 token 內的真值，且 grant 簽的是畫面上那一筆。

---

## 破壞性變更與復原

| 變更 | 影響 | 復原 |
|---|---|---|
| `policy.toml` 的 `partner_public_key` → `partners` | 讀取時自動遷移（Step 5 墊片，**必須同 commit**） | 純 TOML，可手改 `partners = ["brpk_…"]` |
| 所有 `brpol_` policy id 改變 | 跨升級的流通中請求/grant 會 `PolicyMismatch` | 重新建立請求。成本有限：`next_grant_index` 只數已兌換的 grant，**不會消耗輪次**；舊的 pending 請求會自行過期，或用 `breaker deny <自己的 token>` 立即取消 |
| request wire v1 → v2 | v2 token 無法被未升級的 relay 或 partner CLI 讀取 | Step 1 先部署 relay（同時接受 v1/v2）；新 CLI 永遠讀得懂舊 v1 token，所以先升級的 partner 不會被孤立 |
| `breaker request --send <URL>` → `--send --relay <URL>` | CLI 語法變更 | 寫進 release notes；或設 `BREAKER_RELAY` |
| `breaker partner show` → `partner list` | 保留 `show` 為 clap alias | — |
| relay 讀取需簽章 | 舊 CLI 打新 relay 會 401 | **先發佈 CLI 再部署 relay**；`/api/health` 的 `relayApi: 2` 供偵測 |
| D1 `0002` | 新 Worker 的 INSERT 參照 `reason` | `pnpm d1:migrate:remote` 必須在 `pnpm deploy` 之前 |
| `state.sqlite` | 純新增一張 `inbox_cache` 表，既有表未動 | 無須遷移 |

## 已知的殘留風險（寫入 SECURITY.md，不假裝解決）

- 同一使用者身分下的任何本機行程都能讀 `~/.breaker/identity.toml`，loopback 沒有行程身分驗證。
- relay 營運者看得到所有 metadata 與 reason 明文。這批修的是**第三方**，不是營運者。
- 無狀態 Worker 無法防 ±120 秒窗內的重放；改用 header 傳簽章已避免落入請求日誌。
- 無 relay audience 綁定：對 relay A 擷取的簽章可重放到 relay B。修法需 CLI 精確重現 Worker 看到的 origin 字串，footgun 較大，延後並記錄。
- `POST /api/requests` 依設計不驗證（token 自身簽章即是驗證），任何人可用一組新金鑰灌爆他人 inbox。後續以本機已知 requester 允許清單 + relay 端速率限制處理。
- `deny` 簽章無時間戳，可永久重放；影響低（拒絕具冪等性且請求會過期），加時間戳需 lockstep 部署，列為債務。
