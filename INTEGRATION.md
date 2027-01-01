# PhoenixKey — Platform Integration Manifest

> **Là gì**: Khai báo tích hợp của platform **PhoenixKey** — tuân thủ **MagicLamp Platform Integration Standard** (L1 Ecosystem Standard, `SuperApp/Specs/INTEGRATION-STANDARD.md`, v0.1). File này KHÔNG định nghĩa lại chuẩn; nó là bản CONFORMANCE của PhoenixKey theo chuẩn đó.
> **Kiểu tích hợp**: `silent` (§1.3) — PhoenixKey không chiếm UI; cung service API + capability cho module khác. KHÔNG khai `entrypoint`/`route`/`icon`/`navSlot`.
> **Vai trò đặc biệt**: PhoenixKey DID là **root danh tính toàn hệ** (§3.1) — mọi module tiêu thụ danh tính qua service API của PhoenixKey.
> **Owner**: Aladin (founder) · Phoenix agent giữ interface contract. **Cập nhật**: 2026-10-12 (đối chiếu lại bảng §2.1, mục Grant và checklist §6 với mã `PhoenixKey-Database` `github/main` 5a587312 và đo lại prod; chi tiết ở từng dòng. Đợt trước, 2026-09-08: đo lại JWKS trên prod và dán số đo thô: 200 dưới `/api/v1`, 404 ở gốc miền; **gỡ câu "mặc định của `AppTokenVerifier` đã trỏ đúng" — câu đó SAI**, mặc định khi ấy là gốc miền trần và trả 404, đã vá ở cùng đợt; thêm §4.2 vòng nối đầy đủ cho một trang web bên thứ ba, gồm mắt "nhận thẻ ở trang callback rồi xoá khỏi thanh địa chỉ" trước nay chưa có mã ở đâu cả).
> **Nhà canonical**: file này ở **PhoenixKey-SDK** (repo công khai, versioned) — nơi mọi integrator bên ngoài + SuperApp fetch. Bản ở root `PhoenixKeyDID/PhoenixKey-Integration.md` chỉ là con trỏ cho người đọc.

---

## 1. Module Manifest (§1 — silent)

```jsonc
{
  "schemaVersion": "1.0",
  "moduleId": "phoenixkey.identity",        // reverse-DNS, duy nhất toàn ecosystem
  "version": "0.1.0",
  "displayName": { "vi": "PhoenixKey", "en": "PhoenixKey" },
  "integrationKind": "silent",              // §1.3 — cung service API, không UI

  // Capability PhoenixKey YÊU CẦU từ fabric (tối thiểu — nó là provider danh tính) —
  // default-deny, cưỡng chế qua runtime broker (§3.4) — broker CHƯA có mã, xem §2
  "capabilities": {
    "data":    ["read:did", "write:did.anchor", "read:wallet", "write:wallet.tx"],
    "wallet":  ["read:balance", "write:sign"],   // trust-tier cao (SG5) — gated
    "biometric": ["verify"],                       // Secure Enclave, local-only
    "network": ["fabric.api"],                      // KHÔNG free-form egress
    "host": []
  },

  "mergePolicy": "on-chain-total-order",     // anchor DID theo thứ tự on-chain
  "configSchemaRef": "./config.schema.json", // (declarative thuần — §4.1) ⚠ tệp này CHƯA tồn tại: kho SDK không có `config.schema.json` (đo 2026-10-12)
  "billingHooks": [],                         // phí mạng nội bộ, không B2C ở tầng này
  "trustTier": 3,                             // provider danh tính lõi (không phải module tier-0)
  "stakeBondLamp": "0",
  "signature": "<code-signing sig — verify ở Registry>"
}
```

## 2. Service API surface PhoenixKey CUNG CẤP (silent → module khác tiêu thụ)

Mọi capability đi qua **runtime broker per-call, default-deny** (§3.4); module xin scope hẹp trong manifest của chúng.

> ⚠ **Bảng dưới là bề mặt MỤC TIÊU theo chuẩn, không phải danh sách endpoint đang chạy.** **Runtime broker CHƯA có mã** (không có trong SDK lẫn trong `PhoenixKey-Database`, đối chiếu 2026-10-12). Hôm nay máy chủ cưỡng chế bằng `Authorization: Bearer <session_token>` cộng với việc ép `caller_did == path_did` (ví dụ `WalletController.requireSelfDid`, `DidServiceController.requireSelfDid`). Các dòng `wallet.view` · `wallet.send` · `wallet.receive` · `wallet.history` · `staking.*` · `pool.operator` · `dapp.connect` · `knowme.face2fa.*` **chưa có service API** cho module khác gọi: phần ví, pool, dApp chạy trong app di động; không có controller face2fa nào ở Database (`git ls-tree` trên `github/main` không có tệp nào mang tên đó) và SDK không có hàm nào cho nó. Ngoài phần đọc pool/delegation, endpoint HTTP thật chỉ là những gì liệt kê ở §2.1.

| Capability | Mô tả | Ràng buộc chuẩn |
|---|---|---|
| `identity.resolve` / `identity.auth` | Resolve `did:phoenix:…`, cấp token danh tính (audience-bound cho kênh 3, §5.1) | DID gốc + sinh trắc KHÔNG rời Secure Enclave; ký secp256k1/Ed25519 |
| `wallet.view` | Ví 2 loại: **Ví Tiêu chuẩn** (HD/seed CIP-1852, tương thích ví ngoài) + **Ví Phượng hoàng** (custody theo DID, khôi phục guardian). Số dư ADA + native asset động | chain-data qua fabric API (INV-1) |
| `wallet.send` | Gửi có màn xác nhận đầy đủ chống ký-mù: hiện recipient/amount/fee/**policy id** + cảnh báo token trùng tên khác policy | ký qua broker (sinh trắc+PIN); seed/KEK không rời enclave |
| `wallet.receive` / `wallet.history` | Địa chỉ+QR / lịch sử giao dịch | history = chain-data qua fabric API |
| `activation.wakeme` | Tạo ví Phoenix → nạp 1001 LAMP (nay do dịch vụ Wakeme phục vụ qua `/wakeme/*`, không còn ở Database — xem §2.1) | production: ví treasury có kiểm soát + idempotency theo DID + qua fabric API, KHÔNG seed thô |
| `staking.*` | Multi-pool staking, rút thưởng, DRep delegate/vote + Governance Action | — |
| `pool.operator` | SPO tạo/rút pool + rotate KES trên mobile | máy CHỈ ký, node sinh KES; 2FA sinh trắc; timelock retire tuỳ chỉnh |
| `dapp.connect` | Kết nối dApp/sàn Cardano qua WebView + CIP-30 shim | decode đủ 17 loại certificate trước khi ký; cert lạ → chặn |
| `knowme.face2fa.enroll` / `.verify` / `.policy` | Sinh trắc khuôn mặt lớp-2 (Knowme): enroll template gắn DID, verify theo purpose → `{pass, loa, attestation}`, chính sách per-DID. Ống kính (camera+liveness) **tiêu thụ từ MobileCore** (SuperApp), Phoenix match ON-DEVICE | template mã hoá local KHÔNG rời enclave; on-chain CHỈ `H(template‖salt_DID)`+loa (INV-3); attestation = HW_Key ký `{did,purpose,loa,ts,nonce}`. Thiết kế: [[knowme-face-2fa]] |

## 2.1 Trạng thái endpoint LIVE (backend `PhoenixKey-Database`, base `/api/v1`)

Bảng cho integrator (SuperApp) biết **build được vào cái gì NGAY**. Đối chiếu ngày **2026-08-05** với `GET /api/v1/v3/api-docs` trên prod — **66 route đang phục vụ**. Các dòng nêu ngày **2026-10-12** bên dưới đã được đối chiếu lại với `@*Mapping` của từng controller trong `PhoenixKey-Database` `github/main` 5a587312 và đo lại trên prod; dòng không nêu ngày vẫn là số đo 2026-08-05, chưa đo lại — con số 66 route cũng vậy.

Cột trạng thái:
- `READY` — gọi được, có nghiệp vụ thật đằng sau.
- `KHUNG` — route đã công bố nhưng trả mã **9501 "Endpoint not yet implemented"**; đang chờ phụ thuộc ngoài. Client nối trước được, chỉ cần xử mã 9501 như "chưa bật".
- `CHỜ MERGE` — mã đã viết, PR mở, chưa lên prod.
- `MISSING` — chưa có route.

| Năng lực | Endpoint (prefix `/api/v1`) | Trạng thái |
|---|---|---|
| **Tạo DID** | `POST /identity/genesis/build` → từng người bảo hộ ký qua `/identity/genesis/guardian-witnesses` → `POST /identity/genesis/submit` (Person; `POST /identity/register` cũ trả 410 mã `5211`) · `POST /identity/org/create` · `/identity/org/founding` · `POST /identity/asset/create` · resolve `GET /identity/{did}/document` · `/identifiers/{did}` (W3C) · `/identity/{did}/pubkey` · `/identity/{did}/status` | **READY** |
| **Chữ ký phiên web** (QR-pairing) | `POST /auth/session/init` → `GET /auth/session/{id}/stream` (SSE) → mobile `POST /auth/session/{id}/approve` → web nhận `session_token` (JWT **24 giờ** — `PHOENIXKEY_SESSION_TTL_SECONDS`, mặc định 86400) + `linked_device_token` (30 ngày); SSO `POST /auth/token/exchange` → `app_token` 15 phút, xem §"Đổi thẻ phiên lấy thẻ app". Trang gọi thẳng API từ trình duyệt phải đặt `credentials: "include"` ở `init`, `status` và `stream`: `init` đặt cookie `pk_session_binding`, thiếu cookie này thì `status` và `stream` trả 403 mã `1416` (`AuthModule` đã đặt sẵn). Miền của phiên: `init` KHÔNG có header `Origin` ⟹ chỉ app tự cấp (`app.phoenixkey.self`) duyệt được, mọi `domain` khác nhận **1316** `SESSION_DOMAIN_MISMATCH`; `init` có `Origin` là miền đã đăng ký ⟹ approve phải mang đúng miền đó (`dom` trong QR). Trình duyệt tự gắn `Origin`; máy chủ Node gọi `auth.initSession({ origin: "https://<miền>" })`, nhưng `fetch` của Node không giữ cookie nên `getStatus()` và `openStream()` sau đó nhận 403 mã `1416`: máy chủ Node phải tự gọi ba đường này và chuyển cookie `pk_session_binding` từ lời đáp `init` sang `status` và `stream`, hoặc để trang trong trình duyệt gọi `AuthModule` | **READY** |
| **Nhận ADA / xem số dư** | `POST /wallet/register` (Phoenix custody) · `POST /wallet/standard/register` (CIP-1852) · `GET /wallet/{did}/all` · `GET /wallet/standard/{did}` (số dư ADA/LAMP/RING từ Blockfrost). 🔒 **Ba endpoint GET đọc ví — `/wallet/{did}/balance`, `/wallet/standard/{did}`, `/wallet/{did}/all` — bắt Bearer `session` VÀ ép `caller_did == path_did`; DID khác trả 401.** `/wallet/{did}/balance` đã **deprecated** (`@Deprecated(forRemoval = true)` ở `WalletController.balance`; năm trường MAGIC của nó luôn là `0`/`""`) — tích hợp mới dùng `GET /wallet/{did}/all`, SDK `wallet.getAll(did)`. `wallet.getBalance(did)` vẫn gọi được nhưng phải có phiên của chính DID đó. Không có đường đọc ví của người khác: liên kết DID → địa chỉ → số dư là oracle liên kết danh tính, không phải dữ liệu công khai. **Số lượng on-chain trả về là JSON _string_** (oildrop/lovelace/nanogic) — xem §"Hợp đồng số lớn" | **READY** (string-serialize: Database PR #102 đã merge 2026-07-30) |
| **GetLAMP v5** (khoá 1001 LAMP vào vault) | `POST /wakeme/activation/build` (`WakemeModule.buildActivation`, thân camelCase `{userDid, eligibilityTicket?, acceptKinds?}` — `eligibilityTicket` **tuỳ chọn**: dịch vụ tự xin vé RING ở Knowme bằng Bearer người gọi, gửi được thì vẫn nên gửi) → client Enclave ký cả lô → `POST /wakeme/activation/submit` (`WakemeModule.submitActivation`, thân `{batchId, witnesses[], presence?}`). Mỗi người kích hoạt Wakeme **MỘT lần**, trong lô tạo DID; hai đường lẻ `build`/`submit` ngay dưới `/wakeme/` (không có đoạn `activation/`) đã gỡ khỏi máy chủ (trả 404) và khỏi SDK (`buildGetLamp`/`submitGetLamp`). **`/wakeme/*` nay do dịch vụ Wakeme (kho riêng) phục vụ — `PhoenixKey-Database` không còn controller nào bind nó** (đối chiếu `github/main` 5a587312: chỉ còn `WakemeInternalController` ở `/internal/wakeme/authorize`, đường nội bộ). Bí danh `/activation/getlamp/{build,submit}` đã gỡ hẳn (`EndpointRolePolicy`: "Issue #341: alias `/activation/*` gỡ hẳn, chỉ còn `/wakeme/*`") — đừng nối vào | **KHUNG** (ghi ngày 2026-08-05 khi route còn ở Database; chưa đo lại ở dịch vụ Wakeme) — chờ deploy validator `wakeme_vault` (két không khoá v3: không ai giữ khoá; `owned_lamp` là bản ghi trong datum, không có giao dịch rút nó ra ví) |
| Vault Wakeme — đọc | `GET /wakeme/vault/{did}` (bảng điều khiển 2 pha) · `GET /wakeme/pot` (sức khoẻ pot + D hiện tại) — cũng do dịch vụ Wakeme phục vụ. Preprod `GET https://api.phoenixkey.me/api/v1/wakeme/pot` trả **200** (đo 2026-10-12); `GET /wakeme/vault/{did}` trả 401 khi thiếu Bearer. Không còn bí danh `/activation/*` | **KHUNG** (ghi ngày 2026-08-05; chưa đo lại) — chờ deploy validator + Registry |
| Repin két InstantGen (Wakeme) | `POST /wakeme/repin/build` (`WakemeModule.repinBuild`, thân `{did, gen_vault_ref?}`) → ký controller + thiết bị → `POST /wakeme/repin/submit` (`WakemeModule.repinSubmit`, thân `{signed_tx_cbor}`, kết quả `WakemeSubmitResponse`). Chỉ két v5b; két v6 trả **9501**. Cần Bearer phiên của chính DID | **KHUNG** (đối chiếu `WakemeController` ở dịch vụ Wakeme 2026-10-12; chưa đo trên Preprod) |
| ~~Activation cũ (luồng Genie)~~ | ~~`POST /activation/initiate` → `/activation/{id}/confirm-payment` → `/activation/{id}/submit-tx` · SSE `/activation/{id}/events` · `/status` · `/cancel`~~ | 🔴 **GỠ RỒI — đừng nối vào.** Dòng này từng ghi **READY**; sai kể từ **2026-09-03** (`PhoenixKey-Database/docs/VND-GENIE-REMOVAL.md`). Đo lại 2026-09-09: chỉ `ActivationVaultController` bind `/activation`, và nó **không** bind sáu đường này ⇒ **404**. Đo lại 2026-10-12 trên `github/main` 5a587312: **không còn controller nào** bind `/activation` (alias gỡ hẳn; `ActivationVaultController` không còn trong cây) ⇒ sáu đường này vẫn không có máy chủ. SDK nay ném `PhoenixKeyError{code:"flow_retired"}` ngay, không đi mạng (SDK#9). Dùng **GetLAMP v5** ở dòng trên |
| Guardian recovery | `POST /guardians/add` · `/guardians/remove` (owner-signed) | **READY** |
| Khoá on-chain | `POST /keys/authorize` · `/keys/revoke` · `/keys/rotate` (trả txHash) | **READY** |
| Device recovery (Mode B) | `POST /identity/recover-device` (gắn HW key máy mới bằng TAAD_Key) | **READY** |
| Seed export | `POST /seed/export-request` (rotate-before-reveal) | **READY** |
| Sign-relay (web tạo intent, mobile ký) | `POST /sign/request` → `GET /sign/request/{id}` → `POST /sign/{id}/approve` (verify ECDSA + SSE trả sig) | **READY** |
| Config/health | `GET /health/cardano` (network, `lamp_policy_id`, hash+địa chỉ TAAD) · `GET /actuator/health` | **READY** |
| **JWKS** (verify JWT do PhoenixKey phát) | `GET /api/v1/.well-known/jwks.json` | **READY** — đo lại 2026-10-12 trên prod: **200**, một khoá Ed25519 (`kid` `phoenixkey-ed25519-1`); đường gốc miền `https://api.phoenixkey.me/.well-known/jwks.json` vẫn **404**. Số đo trước đó, 2026-09-08: **200** `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"phoenixkey-ed25519-1",…}]}`. Lỗi CORS trả 400 cho mọi client (kể cả server-to-server) đã vá: Database **PR #123 merge 2026-08-05**, mapping riêng `/.well-known/**` với `allowCredentials(false)` đăng ký TRƯỚC `/**` (`config/WebConfig.java`). ⚠ Còn lại **việc ops**: đường **gốc miền** `https://api.phoenixkey.me/.well-known/jwks.json` vẫn **404** vì `context-path=/api/v1` — RFC 8615 đòi ở gốc miền, cần nginx rewrite. Cho tới khi có rewrite, client phải trỏ thẳng đường `/api/v1/...`. **Bản trước của dòng này ghi "mặc định của `AppTokenVerifier` đã trỏ đúng" — SAI**: mặc định khi ấy là gốc miền trần, tức đúng đường 404. Đã vá cùng đợt 2026-09-08; nay mặc định thật sự trỏ đường có `/api/v1`, và có bài kiểm ghim chuỗi đó (`test/jwksUrl.test.ts`) |
| **Sinh MAGIC từ số dư LAMP** | `GET /wakeme/vault/{did}/magic` (MAGIC hằng ngày — **đọc số dư**, không đụng LAMP) · `GET /wakeme/gen-entry` (ranh giới engine Gen ↔ SDK MAGIC). Trường `magic` trong `GET /wallet/{did}/all` là khối `MagicAccount` `{source: "vault"|"unwired", available, accrued, expired, vault_count, magic_absent_reason}` (`WalletDtos.WalletsAllResponse.MagicAccount`, đơn vị nanogic, chuỗi thập phân): khi `source` là `"unwired"` các trường số là `null` kèm `magic_absent_reason` — không phải `0`. Hai route `/wakeme/vault/{did}/magic` và `/wakeme/gen-entry` nay ở dịch vụ Wakeme, không còn ở Database | **KHUNG** — chờ engine Gen bên MAGIC. Ba cửa sinh MAGIC bên MAGIC: **InstantGen** (tiêu ngay) + **ScheduleGen** (các epoch sau) — hai cửa này nguồn là LAMP — và **PrepaidGen** (nguồn là RING khoá vào quỹ, rút dần hạn-mức; không đọc số dư LAMP). Nguồn: `PrepaidGen/README.md` @ MAGIC `7b9e889` (`origin/main` đo 2026-10-04: thư mục `PrepaidGen/` có `DESIGN.md`, `README.md`, `offchain/`, `onchain/`, `tests/`); danh sách ba cửa do `WakemeController` nêu ở câu 410 của GetMAGIC |
| **Gửi ADA** (build/submit tx tổng quát) | `POST /wallet/tx/submit` — client dựng+ký CBOR local, backend relay lên chain (không state). Khác `/wakeme/activation/submit` (nộp lô kích hoạt Wakeme). Bản trước đối chiếu với `/activation/{id}/submit-tx` — đường đó **đã gỡ 2026-09-03**, nên phép đối chiếu cũ trỏ vào một thứ không còn | **READY** (Database PR #76 merge 2026-07-24) |
| **OrgDID uỷ-quyền thao tác LAMP** | `POST /identity/org/{orgDid}/mint-lamp` — OrgDID single-owner ký challenge → server phát **Grant** uỷ-quyền (`action` = `mint:LAMP`/`pot:fund`/`pot:distribute`). **KHÔNG đúc LAMP, KHÔNG submit tx** — chỉ verify chữ ký controller + phát Grant tự-verify (Anchorme §11.2). Xem mẫu §"Grant uỷ-quyền LAMP" | **READY** (Database PR #119 merge 2026-08-03) — phía tiêu Grant đã có route tra cứu / consume / revoke, nhưng consume chỉ ghi nhận chứ không ráp tx; xem ghi chú cuối mục Grant |
| **Đúc/nạp LAMP thật (bên tiêu Grant)** | **KHÔNG phải endpoint PhoenixKey.** LAMP là 1 policy cố-định-36-tỷ, đúc một lần bởi kho phân phối (`dist_treasury`, thuộc **MagicLamp/LAMP**) — không có "mint LAMP theo từng OrgDID". `dist_treasury` **tiêu Grant ở trên** để ráp+ký+submit tx thật; PhoenixKey chỉ cấp OrgDID + uỷ-quyền. Tx đã ký relay qua `POST /wallet/tx/submit` | **ngoài phạm vi PhoenixKey** (→ LAMP) |
| **Pool — đọc** | `GET /pools?page=` · `GET /pools/{pool_id}` (số + metadata) · `GET /delegation/status/{stake_address}` (account chưa kích hoạt trả state đầy đủ, không 404) | **READY** (Database PR #77 merge 2026-07-24) |
| **Tạo pool / SPO — ký** | không có endpoint; mobile dựng + ký cert đăng ký pool (CIP-1852) rồi gửi qua `POST /wallet/tx/submit`. Backend không giữ khoá vận hành pool | **client-side** |
| Danh sách OrgDID | `GET /identity/org` (Bearer; DID lấy từ phiên, endpoint không nhận tham số DID) — trả org caller sở hữu (`role: "owner"`) hoặc đồng kiểm soát m-of-n (`role: "member"`), `orgs` rỗng nếu chưa gắn org nào (`OrgController.listOrgs`; SDK `org.list()`). Tạo / nâng cấp: `/identity/org/create`, `/identity/org/founding`, `/identity/org/{orgDid}/upgrade-authority` | **READY** |
| **Claim LAMP theo ETD / Airdrop / SRCL** | không có route nào (`/airdrop-claim/...` trả 404). Cơ chế Merkle + tham số đợt phát thuộc **LAMP**, không phải PhoenixKey | **MISSING** — chờ chốt ranh giới với LAMP |
| Tên người dùng, thiết bị, nhật ký, hỗ trợ | `PUT /identity/username` (Bearer; `UsernameController.setUsername`) · `GET /identity/by-username/{username}` · `GET /identity/nodes` · `POST /devices/register` · `GET /activity-logs` · `POST /support/session/init` · `GET /tx/estimate?type=…` | **READY** (`/tx/estimate` là **GET** với tham số `type` ∈ `key_rotation` · `create_did` · `update_did` · `seed_export` · `guardian_add` · `guardian_remove`; trả `{type, magic, unit: "MAGIC"}` lấy từ bảng cố định `MiscController.FEE_ESTIMATES_MAGIC` — 12 · 12 · 12 · 0 · 8 · 8 MAGIC, `type` lạ nhận 12 — chứ không phải 200.000 lovelace; chưa ước lượng thật. **Đòi Bearer**: đường này không nằm trong danh sách công khai của `AuthRequiredInterceptor`, và prod trả 401 khi thiếu (đo 2026-10-12). Cùng vậy với `GET /identity/nodes` (401 khi thiếu, đo 2026-10-12) và `POST /support/session/init` (không nằm trong danh sách công khai; chưa gọi thử trực tiếp). Từ SDK 0.9.1, `fees.estimate()`, `network.getNodes()` và `support.initSession()` gửi Bearer của phiên, và ném `Not authenticated` — không đi mạng — khi chưa đăng nhập) |
| **Truy cập bằng eID quốc gia** | `GET /identity/access/methods` (danh mục phương thức xác thực **của hệ**) · `POST /identity/access/eid/begin` · `POST /identity/access/eid/complete`. Công khai, trần nhịp theo IP. Xem §"Đăng nhập bằng eID" bên dưới | **READY** (route) — đã merge: Database [PR #335](https://github.com/PhoenixKeyDID/PhoenixKey-Database/pull/335) và [PR #445](https://github.com/PhoenixKeyDID/PhoenixKey-Database/pull/445) (`EidAccessController`). Sổ bộ chuyển đổi OIDC (`application.yml`, mục `eid.oidc`) để **rỗng** nên `POST /identity/access/eid/begin` trả **503** mã **2018** trên prod (đo 2026-10-12) cho tới khi nối một hệ eID thật; `GET /identity/access/methods` vẫn trả 200. Client dựng được cả hai bước NGAY; bộ chuyển đổi eID thật nối sau, hợp đồng không đổi |
| **Khai dịch vụ của DID** (nguồn `redirectUri` cho SSO, xem §4.2) | `POST /identity/{did}/services` · `GET /identity/{did}/services` · `DELETE /identity/{did}/services/{fragment}` — Bearer của chính DID đó (`DidServiceController.requireSelfDid`) | **READY** |
| ⚠ Tàn dư mô hình cũ — **đừng nối vào** | `POST /wallet/magic/claim` luôn trả **410 Gone** mã `MAGIC_CLAIM_DEPRECATED` (1324) — MAGIC không đúc, không claim; SDK 0.8.0 đã gỡ `claimMagic()` và kiểu `MagicClaimResult`. `POST /wakeme/getmagic/{quote,checkout}` + `GET /wakeme/getmagic/{orderId}` (module GetMAGIC) **đã bỏ từ 2026-09-14** — máy chủ trả **410** `GETMAGIC_MODULE_RETIRED` (mã 1364). SDK 0.8.0 đã gỡ `quoteMagic` / `checkoutMagic` / `getMagicOrder`; không có thay thế — luồng MAGIC đi qua két MAGIC (xem dòng "Sinh MAGIC từ số dư LAMP") | **đã gỡ khỏi SDK** |

**SDK chưa có hàm cho các route sau — gọi HTTP trực tiếp** (đối chiếu `src/` của SDK, 2026-10-12): tạo DID người dùng `POST /identity/genesis/build` → từng người bảo hộ ký qua `/identity/genesis/guardian-witnesses` → `POST /identity/genesis/submit`; `POST /wallet/standard/register` và `GET /wallet/standard/{did}`; `POST /wallet/tx/submit`; `POST /keys/authorize` · `/keys/revoke` · `/keys/rotate` (SDK chỉ bọc `/keys/devices/**`); `POST /identity/recover-device`; `/identity/access/*` (eID); `/identity/{did}/services`; `PUT /identity/username`; `GET /health/cardano`. `GET /wallet/{did}/all` nay có `wallet.getAll(did)`.

### ⚠ Quy ước đặt tên TRÊN DÂY — `snake_case`, không phải `camelCase`

**Đọc mục này trước khi viết bất kỳ client nào.** Backend đặt `spring.jackson.property-naming-strategy: SNAKE_CASE` toàn cục (`PhoenixKey-Database/src/main/resources/application.yml:9`). Java record giữ `camelCase` trong mã, Jackson convert khi (de)serialize. Nên **tên trên dây luôn là `snake_case`**: `owner_did`, `owner_signature`, `amount_lamp`, `valid_ttl_seconds`, `grantee_did`, `registration_number`, `tx_hash`, `org_did`.

Lỗi này ngấm ngầm vì trường **một từ** (`action`, `resource`, `nonce`, `name`) thì snake == camel nên bind bình thường. Chỉ trường **nhiều từ** rơi lặng lẽ, rồi `@NotBlank` báo "required" cho đúng trường client tin là đã gửi. Đo thật 2026-08-05, cùng một thân yêu cầu chỉ khác cách đặt tên:

```
# camelCase
POST /api/v1/identity/org/{orgDid}/mint-lamp   {"amountLamp":"…","ownerDid":"…","ownerSignature":"…", …}
→ 400 {"code":9800,"message":"amountLamp: amountLamp is required; ownerDid: ownerDid is required; …"}

# snake_case
POST /api/v1/identity/org/{orgDid}/mint-lamp   {"amount_lamp":"…","owner_did":"…","owner_signature":"…", …}
→ 404 {"code":2002,"message":"OrgDID not found: …"}     ← đã qua validation, tới bước tra DB
```

Hai ngoại lệ **giữ camelCase** vì chuẩn ngoài quy định: **W3C DID Document** (`GET /identity/{did}/document`) và **JWKS** RFC 7517 (`GET /.well-known/jwks.json`) — cả hai mang `@JsonNaming(LowerCamelCaseStrategy)` riêng.

> `GET /api/v1/v3/api-docs` (springdoc) **công bố camelCase — sai**: springdoc không áp naming strategy. Đừng sinh client từ nó mà không đổi tên. Mục này là nguồn đúng.

### Mẫu byte của thông điệp phải ký

Các route tạo DID con, thêm khoá và khôi phục thiết bị bắt chữ ký trên một chuỗi byte dựng theo cùng một khuôn. Dựng sai một byte thì máy chủ báo chữ ký không hợp lệ, không chỉ ra byte nào sai.

```
thông điệp = tiền tố ASCII (gồm cả dấu ":" cuối, không kèm độ dài)
             rồi với từng trường, theo đúng thứ tự:
             u32 big-endian = số BYTE UTF-8 của trường ‖ các byte đó
```

- Trường vắng mặt là `00 00 00 00`, không được bỏ qua.
- Số viết dạng thập phân, không dấu `+`, không số 0 đứng đầu.
- Độ dài đếm byte UTF-8, không đếm ký tự: `"é"` là 2.

Hai vectơ để đối chiếu bộ dựng của bạn:

| Tiền tố, trường | Kết quả (hex) |
|---|---|
| `P:`, `"ab"` | `50 3a 00 00 00 02 61 62` |
| `P:`, 300 chữ `a` | bắt đầu `50 3a 00 00 01 2c 61 61`, tổng 306 byte |

**Bọc tên mạng trước khi ký.** Gọi `M` là thông điệp dựng theo khuôn trên, hoặc theo khuôn riêng của từng luồng. Byte đưa vào phép ký tuỳ mạng máy chủ đang chạy:

| Mạng | Byte được ký |
|---|---|
| `preprod` | `M`, không thêm gì |
| `preview`, `mainnet` | ASCII `PHOENIXKEY_NET:<mạng>:` rồi tới `M` |

- Bọc đúng một lần, ở lớp ngoài cùng, trước khi băm. `M` đã bắt đầu bằng `PHOENIXKEY_NET:` luôn bị từ chối, kể cả ở Preprod.
- Tên mạng viết đúng chữ thường, lấy từ cấu hình của ứng dụng, không lấy từ phản hồi máy chủ. Sai mạng thì máy chủ báo cùng mã lỗi với chữ ký sai.
- SDK: `wrapOffchainMessage(network, M)` (Python: `wrap_offchain_message`). `client.enrollment` tự bọc theo `environment`. `buildDeviceProofMessage`, `buildDeviceClaimMessage` (tham số `network`) và `buildAssetMintChallenge` (trường `network`) trả về byte đã bọc, đừng bọc thêm. Chữ ký cho `guardians` và `org` do ứng dụng dựng thì ứng dụng tự bọc.
- Mạng khai ở hai chỗ, phải giống nhau: `environment` của `PhoenixKeyClient` (phía ký và gửi) và `network` của `PhoenixKeyVerifier` (phía kiểm, ở máy chủ của ứng dụng). `PhoenixKeyVerifier` không đọc `environment`: đặt `phoenixkeyApiUrl` khác mặc định mà quên `network` thì hàm dựng ném `verifier_network_required`. Mọi mặc định đều là `preprod`.
- **Không bọc:** `tx_body_hash` của giao dịch Cardano, CIP-8, JWS, lời khôi phục v2 trừ lời huỷ, lời nối DID giữa hai mạng, chứng thư vận hành node và lệnh thu hồi nó, `SUPERAPP_PRESENCE_ACTIVATION_BATCH:`, và `intent_signature` của phiên đăng nhập mang `sign_intent`. `signing_message` ở `/sign` thì bọc.
- `canonical_challenge_hex` và `member_signatures[].challenge_hex` là byte đã bọc: kiểm chữ ký thẳng trên đó.
- Đúc tài sản ở `mainnet`, `preview`: thông điệp có thêm trường thứ bảy là tên mạng, và thân yêu cầu gửi `network`. `client.asset.createAsset` lấy mạng từ `environment`; `request.network` khác `environment` thì báo lỗi `asset_network_mismatch` trước khi gửi. `buildAssetMintChallenge` là hàm rời, không biết `environment`: truyền `network` cho nó.

**Chủ DID ký để tạo DID con** (`POST /identity/{service,agent,device}/create`, trường `owner_signature`). Trường thêm vào mà không gửi thì là `""`:

| Trường hợp | Tiền tố | Các trường |
|---|---|---|
| Chung | `PHOENIXKEY_CHILD_DID_CREATE:` | `owner_did`, `entity_type`, `label`, `nonce`, `initial_public_key_hex` (`""` khi không gửi) |
| Agent có `key_type` hoặc `purpose` | như trên | thêm `key_type`, `purpose` |
| Device có `key_type`, `device_class` hoặc `enrollment_offer_id` | như trên | thêm `key_type`, `device_class`, `enrollment_offer_id` |
| Nhận thiết bị xin ghép (`POST /device/enrollment-offers/{offer_id}/claim`) | như trên | tám trường của dòng Device; khoá, `key_type`, `device_class` lấy từ lời xin ghép, `enrollment_offer_id` là `offer_id` |

`key_type` và `purpose` chỉ tính là có khi khác rỗng. `device_class` và `enrollment_offer_id` tính là có ngay khi trường xuất hiện trong thân yêu cầu, kể cả `""`: không dùng thì bỏ hẳn trường đó.

**Khoá mới tự ký để chứng minh có khoá bí mật** (trường `new_key_signature`). Chữ ký sai trả HTTP 403 mã `2027`. Ngoại lệ là ghép thiết bị không màn hình (`/device/enrollment-offers…`, trường tên `device_signature`): chữ ký sai trả HTTP 400 mã `5320`, cùng câu trả lời với `offer_id` không tồn tại.

Thiếu chữ ký thì các khuôn `…_POP_V1:` luôn từ chối. Các khuôn `PHOENIXKEY_KEY_ACCEPT…:` chỉ từ chối khi máy chủ bật `require_new_key_proof` (đọc ở `GET /api/v1/public/flags`), trừ một ca: chủ là tổ chức có ngưỡng ký thì tạo ServiceDID (hay DID con nào khác) luôn đòi `new_key_signature`, bất kể cờ. Luôn gửi chữ ký, và đừng coi một khoá đã gắn là bằng chứng rằng khoá đó từng tự ký. Khuôn phụ thuộc loại DID và loại khoá:

| Việc | Tiền tố | Các trường |
|---|---|---|
| `POST /keys/authorize` | `PHOENIXKEY_KEY_ACCEPT:` | `user_did`, `public_key_hex`, `key_role`, `nonce`, `op_seq` |
| `POST /keys/rotate` | `PHOENIXKEY_KEY_ACCEPT:` | `user_did`, `new_public_key_hex`, `nonce`, `op_seq` |
| `POST /identity/recover-device` theo `user_did` | `PHOENIXKEY_KEY_ACCEPT:` | `user_did`, `new_hw_public_key_hex`, `nonce` |
| `POST /identity/recover-device` theo `username` | `PHOENIXKEY_KEY_ACCEPT_USERNAME:` | `username` (chữ thường, cắt khoảng trắng hai đầu), `new_hw_public_key_hex`, `nonce` |
| `POST /identity/recover-device` theo `document` | `PHOENIXKEY_KEY_ACCEPT_DOCUMENT:` | loại giấy tờ, rồi từng cặp tên trường, giá trị (sau khi máy chủ chuẩn hoá, xếp theo tên trường), `new_hw_public_key_hex`, `nonce` |
| Tạo ServiceDID; tạo AgentDID không gửi `key_type` | `PHOENIXKEY_KEY_ACCEPT:` | `owner_did`, `entity_type`, `initial_public_key_hex`, `nonce` |
| Tạo AgentDID với `key_type` = `ed25519` | `PHOENIXKEY_AGENT_POP_V1:` | `owner_did`, `"agent"`, `purpose`, `key_type`, `initial_public_key_hex`, `nonce`, `pop_expires_at` |
| Tạo DeviceDID (`POST /identity/device/create`) | `PHOENIXKEY_DEVICE_POP_V1:` | `owner_did`, `"device"`, `device_class`, `key_type`, `initial_public_key_hex`, `offer_id` = `""`, `nonce`, `pop_expires_at` |

Khi chủ là tổ chức ký theo ngưỡng, `proposal_id` đứng ở chỗ `nonce` trong `PHOENIXKEY_KEY_ACCEPT:`. ServiceDID nhận khoá Ed25519 chỉ khi chủ là tổ chức như vậy; chủ là một người thì gửi khoá P-256 và không gửi `key_type`.

**Thiết bị không màn hình xin ghép:**

| Bước | Tiền tố | Các trường |
|---|---|---|
| `POST /device/enrollment-offers` | `PHOENIXKEY_DEVICE_POP_V1:` | `""` (chưa có chủ), `"device"`, `device_class`, `key_type`, `device_pubkey`, `""` (chưa có mã), `nonce`, `expires_at` |
| Hỏi trạng thái (header `X-Device-Signature`, `X-Device-Signed-At`) | `PHOENIXKEY_DEVICE_OFFER_POLL_V2:` | `offer_id`, `signed_at` |
| `POST /device/enrollment-offers/{offer_id}/confirm` | `PHOENIXKEY_DEVICE_POP_V1:` | `owner_did` của người đã nhận thiết bị, `"device"`, `device_class`, `key_type`, `device_pubkey`, `offer_id`, `nonce`, `expires_at` |

Thiết bị từ chối người đã nhận: `POST /device/enrollment-offers/{offer_id}/reject`, header `X-Device-Signature` ký `PHOENIXKEY_DEVICE_OFFER_REJECT_V2:` với hai trường `offer_id`, `owner_did` (chủ đã nhận, đọc từ lượt hỏi trạng thái).

`signed_at` là giây Unix viết thập phân, đúng giá trị gửi ở header `X-Device-Signed-At`. Máy chủ từ chối (mã `5320`) khi giá trị này lệch giờ của nó quá 120 giây, nên mỗi lượt hỏi phải ký lại và đồng hồ của thiết bị phải đúng.

**Nội dung mã QR và mã đối chiếu.** SDK dựng và đọc bằng `buildDeviceEnrollmentLink`, `parseDeviceEnrollmentLink`, `deviceEnrollmentCheckCode`; ứng dụng viết bằng ngôn ngữ khác theo đúng mẫu này:

```
phoenixkey:device-enroll?v=1&o=<offer_id>&k=<device_pubkey>&t=<key_type>&c=<device_class>&e=<giây Unix hết hạn>
```

Mã đối chiếu: nối `PHOENIXKEY_DEVICE_OFFER_CHECK_V1:` với bốn trường `offer_id`, `device_pubkey`, `key_type`, `device_class` theo cách đóng khung ở trên, băm SHA-256, lấy 5 byte đầu, viết thành 8 ký tự (5 bit mỗi ký tự, bit cao trước) bằng bảng `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, chèn `-` ở giữa. Đối chiếu: `offer_id` = `0123456789abcdef0123456789abcdef`, khoá là `ab` lặp 32 lần, `ed25519`, `ci_runner` cho ra `ASFL-MKSP`.

- Ứng dụng phải **tự tính** mã đối chiếu từ nội dung vừa quét, rồi để chủ so với mã trên màn hình của thiết bị **trước khi** ký nhận. Đọc mã từ QR hay từ máy chủ thì không chứng minh được gì. So khớp là thứ chặn kẻ dán QR của máy khác vào chỗ QR thật.
- Thiết bị chỉ gọi `confirm` với `owner_did` mà nó chờ, hoặc `owner_did` đã được người ngồi trước thiết bị đồng ý.

- `expires_at` và `pop_expires_at` là giây Unix, phải lớn hơn giờ máy chủ và không quá 600 giây sau đó.
- Khoá Ed25519: 32 byte viết 64 ký tự hex thường, chữ ký 64 byte (128 hex) trên chính thông điệp.
- Khoá P-256: chữ ký DER (hex) trên SHA-256 của thông điệp; dạng `r ‖ s` thô bị từ chối. Đây là chữ ký gửi cho API này; bộ `ECDSA_P256` (`0x0302`) trong [signature-codes.md](signature-codes.md) thì ngược lại, dùng `r ‖ s`. Khoá thiết bị viết dạng SEC1 nén, 66 ký tự hex thường.

### Mẫu OrgDID — `POST /identity/org/create` (single-owner)

Đường **`/identity/org/create`** (KHÔNG phải `/identity/org` trơn — bản đó trả 404). Owner ký challenge canonical bằng HW_Key đang active của `owner_did`.

```
POST /api/v1/identity/org/create
Content-Type: application/json
{
  "owner_did": "did:phoenix:<b32-13>:<hex-64>",   // PersonDID sở hữu, phải đã register
  "name": "Công ty TNHH ABC",                      // 1–100 ký tự, KHÔNG cần duy nhất
  "registration_number": "0312345678",             // tuỳ chọn (MST); "" nếu không có
  "owner_signature": "<hex>",                      // ECDSA/Ed25519 ký challenge dưới
  "nonce": "<1–64 ký tự>"                          // dùng-1-lần theo (owner_did,nonce)
}

challenge = "PHOENIXKEY_ORG_MINT:" ‖ frame(owner_did) ‖ frame(name) ‖ frame(registration_number||"") ‖ frame(nonce)
// frame(x) = độ dài UTF-8 của x, 4 byte big-endian, rồi tới các byte đó. Trường vắng vẫn chiếm khung 00 00 00 00.
// Tiền tố đi ra byte thô, không có khung. Khuôn nối ":" đời cũ bị từ chối.
// Ngoài Preprod, ký wrapOffchainMessage(network, challenge) thay cho challenge.
// KHÔNG băm ở tầng ứng dụng (ECDSA/Ed25519 tự băm bên trong).
// name tiếng Việt giữ nguyên UTF-8, không NFC/NFD, không percent-encode.

200 → { "code":1000, "message":"Org minted",
        "result": { "org_did":"did:phoenix:...", "owner_did":"did:phoenix:...", "tx_hash":"<hex>" } }
400 code 9800 thiếu field · 403 chữ ký owner sai · 404 owner_did chưa register · 409 nonce đã dùng
```

`tx_hash` hiện là tx publish metadata-6789 (chuyển sang TAAD-UTxO-mint khi validator OrgDID deploy). `m-of-n`: `POST /identity/org/founding`; nâng single→threshold: `POST /identity/org/{orgDid}/upgrade-authority`.

### Grant uỷ-quyền LAMP — `POST /identity/org/{orgDid}/mint-lamp`

Nghĩa: OrgDID (GreenSun) là **danh tính ký/uỷ quyền** cho thao tác LAMP treasury/pot — **KHÔNG đúc token**. Endpoint verify controller của OrgDID đã ký, rồi phát **Grant** tự-verify (Anchorme §11.2). `dist_treasury` (MagicLamp) tiêu Grant để ráp+ký+submit tx thật. LAMP giữ cung cố-định 36 tỷ.

```
POST /api/v1/identity/org/{orgDid}/mint-lamp
Content-Type: application/json
{
  "action": "mint:LAMP",              // mint:LAMP | pot:fund | pot:distribute
  "resource": "<pot-id / addr kho>",  // đích của action (≤200 ký tự), opaque với backend
  "amount_lamp": "26000000000000000", // oildrop (đơn-vị-nhỏ-nhất) — CHUỖI big-number
  "grantee_did": "did:phoenix:...",   // tuỳ chọn: bên được uỷ quyền thực thi (vd operator dist_treasury)
  "valid_ttl_seconds": 3600,          // tuỳ chọn, 60–604800: HẠN theo GIÂY (client KHÔNG cần đồng hồ slot)
  "owner_did": "did:phoenix:...",     // controller single-owner của org_did (phải == owner của org)
  "owner_signature": "<hex>",         // ký challenge dưới, bằng HW_Key ĐANG ACTIVE của owner_did
  "nonce": "<1–64 ký tự>"             // dùng-1-lần theo (owner_did,nonce)
}

challenge = "PHOENIXKEY_ORG_LAMP:" ‖ frame(org_did) ‖ frame(action) ‖ frame(amount_lamp) ‖ frame(resource)
          ‖ frame(grantee_did||"") ‖ frame(valid_ttl_seconds||"") ‖ frame(nonce)
// frame() như mẫu OrgDID ở trên; valid_ttl_seconds là chuỗi thập phân. Ngoài Preprod cũng bọc tên mạng.
// ⚠ amount_lamp đứng TRƯỚC resource — ngược thứ tự khai báo trong thân yêu cầu.
// Server tự tính valid_from_slot = tip hiện tại, valid_until_slot = valid_from_slot + valid_ttl_seconds (≈1 slot/s).

200 → { "code":1000, "message":"LAMP authorization grant issued",
        "result": { "grant_id":"<uuid>", "grantor_did":"<org_did>", "grantee_did":..., "action":"mint:LAMP",
                    "resource":..., "amount_lamp":"26000000000000000", "valid_from_slot":..., "valid_until_slot":...,
                    "nonce":..., "status":"ISSUED", "signer_did":..., "signer_public_key_hex":"<hex>",
                    "signature":"<hex>", "canonical_challenge_hex":"50484f45...", "revocable":true } }
403 chữ ký sai / signer không phải controller · 404 org_did không tồn tại · 409 nonce đã dùng · 409 org không single-owner (m-of-n chưa hỗ trợ) · 400 valid_until_slot đã quá hạn
```

`dist_treasury` xác minh Grant bằng cách re-verify `signature` trên các byte giải từ `canonical_challenge_hex` (đã gồm tên mạng, không bọc lần nữa) với `signer_public_key_hex` (controller HIỆN-TẠI của `grantor_did`) + còn hạn + chưa thu-hồi. `amount_lamp` là CHUỖI oildrop — parse bằng `BigInt`.

**Grant là năng lực dạng bearer.** Cất Enclave/Keychain, KHÔNG AsyncStorage.

> 🔴 **ĐÍNH CHÍNH 2026-08-10 — bản trước của mục này hứa một thứ không có gì đỡ.**
>
> Bản trước viết: *"luôn đặt `grantee_did` = DID của operator `dist_treasury`. Đặt rồi thì lộ Grant không còn tự động thành mất tiền."* **Sai.** Đặt `grantee_did` hiện KHÔNG đổi gì về mức rủi ro, vì không có chỗ nào kiểm nó:
>
> - **On-chain: không kiểm, và không kiểm được.** `dist_treasury` nhận đúng MỘT tham số `authority` (pkh) và toàn bộ thân spend là một dòng — `list.has(self.extra_signatories, authority)`. Nó không đọc datum, không đọc redeemer, và **không bao giờ nhìn thấy `grantee_did`**. Ai giữ khoá `authority` thì rút được, có Grant hay không, `grantee_did` điền hay để trống.
> - **Backend: cũng không kiểm.** `granteeDid` được kiểm ĐỊNH DẠNG lúc phát (`OrgLampGrantRequest.granteeDid`), vào chuỗi byte đã ký ở vị trí thứ sáu (`OrgServiceImpl.buildLampGrantChallenge`), và lưu vào `OrgLampGrant.granteeDid` (cả ba ở `PhoenixKey-Database` `5a587312`; số dòng bản trước đã trôi nên đổi sang tên hàm). Không có bên nào ĐỌC nó ra để so: phía tiêu đã có (`OrgServiceImpl.consumeLampGrant`) nhưng nó xác thực bằng chữ ký của khoá `dist_treasury` trên `PHOENIXKEY_ORG_LAMP_CONSUME:<grantId>:<txHash>:<nonce>`, không so với `grantee_did`; chỉ phần dựng bản tóm tắt cho `listLampGrants` đọc trường này ra để trả lại.
>
> ⟹ **`grantee_did` hôm nay là một trường ghi-vào-sổ, không phải một cổng.** Nó ràng buộc chữ ký (đổi giá trị là đổi challenge là hỏng chữ ký), nhưng nó không ràng buộc **ai tiêu được**.
>
> **Vẫn nên điền**, vì hai lý do thật: (a) nó vào chuỗi byte đã ký nên nó ghi lại **ý định** của bên phát, dùng được cho đối soát và cho phía tiêu sau này; (b) khi phía tiêu bắt đầu kiểm trường này, Grant đã phát mà bỏ trống thì không hồi tố siết được. Nhưng **đừng coi việc điền là một biện pháp giảm hại đang có hiệu lực** — biện pháp duy nhất đang có hiệu lực là cất kỹ.
>
> Để trống hợp lệ đúng một ca: lúc phát chưa biết operator là DID nào. Đó là **ngoại lệ có điều kiện**, không phải "tuỳ chọn".

> **Phía tiêu Grant đã có route, nhưng CHƯA có bên nào kiểm `grantee_did` — đọc trước khi lên lịch.** Trên `PhoenixKey-Database` `github/main` 5a587312 (`OrgController` + `OrgServiceImpl`): `GET /identity/org/{orgDid}/grants` (Bearer; chỉ controller hiện tại của org đọc được; `ISSUED` quá hạn được tính lại thành `EXPIRED` theo slot hiện tại, không lưu), `POST /identity/org/grants/{grantId}/consume` (chữ ký khoá `dist_treasury`; chuyển `ISSUED` → `CONSUMED` và ghi `txHash`; gọi lại cùng `txHash` là idempotent; fail-closed — chưa cấu hình khoá thì từ chối) và `POST /identity/org/{orgDid}/grants/{grantId}/revoke` (owner ký). SDK có sẵn `org.listLampGrants` · `org.consumeLampGrant` · `org.revokeLampGrant`; `revocable: true` nay có cơ chế thật. **Nhưng consume chỉ GHI NHẬN** rằng Grant đã tiêu — nó không ráp, không ký, không submit tx — và on-chain `dist_treasury` vẫn không nhìn thấy Grant (xem khối trên). Lấy được Grant, kể cả đánh dấu đã tiêu, KHÔNG có nghĩa LAMP chảy.

### Hợp đồng số lớn — số lượng on-chain là JSON _string_

Tổng cung LAMP = 3,6×10¹⁶ oildrop > `Number.MAX_SAFE_INTEGER` (9,007×10¹⁵). Vì vậy các trường **số lượng đơn-vị-nhỏ-nhất** (`balances.{lovelace,lamp,ring}`, `magic.{available,accrued}`, `amount_lamp`/`amount_lovelace`, `d_oildrop`, `pot_balance_lamp`) serialize thành **chuỗi**, không phải number — để `JSON.parse` không mất chữ số ở ví/kho lớn. Client parse bằng `BigInt`/`bigint`. Trường **slot/ngày/phase/đếm** vẫn là number. (Đổi này: Database PR #102, đã merge 2026-07-30.)

> **Prod ĐANG SỐNG.** Base URL `https://api.phoenixkey.me/api/v1` — mọi route nằm dưới context-path `/api/v1`; gốc `https://api.phoenixkey.me/` trả 404 là **đúng hành vi**, không phải sự cố. Điểm kiểm nhanh:
>
> ```
> GET https://api.phoenixkey.me/api/v1/actuator/health   → 200 {"status":"UP"}
> GET https://api.phoenixkey.me/api/v1/health/cardano    → 200
>      Swagger  https://api.phoenixkey.me/api/v1/swagger-ui.html
> ```
>
> ⚠ **Số đo 2026-08-04, CHƯA đo lại — và giá trị `lamp_policy_id` bên dưới nay đã bị tuyên chết.** `5e83cd3e…` là `lamp_policy` V1: `mint_authorized` mở nhánh burn cho bất kỳ ai, trái bất biến "LAMP cố định 36 tỷ, KHÔNG burn", nên nó nằm trong danh sách cấm của đường deploy. Nếu `/health/cardano` hôm nay còn trả giá trị đó thì đó là **lỗi cấu hình đang chạy**, không phải một giá trị dùng được — số dư LAMP đọc qua nó sẽ luôn ra 0, im lặng. Đo lại trước khi tin: `curl -s <host>/api/v1/health/cardano`. Đừng lấy `lamp_policy_id` từ đây làm policy của **token** — xem §5, hai thứ khác nhau.
>
> Nguyên văn số đo cũ, giữ để tra: `/health/cardano` trả đủ `lamp_policy_id` = `5e83cd3e9c9e66dc989e64626dde2aa23be552f8a08485398137352a`, `taad_script_hash` = `f8d8bb57ff472d1c7269ec00a31444bfae82c5d045977787e4c589b9`, `taad_script_address` = `addr_test1wrud3w6hlarj68rjd8kqpgc5gjl6aqk96pzewau8unzcnwg8sn0ql`, `taad_script_cbor_hex` (19548 ký tự), và `taad_script_hash_history` (2 hash cũ). Client đối chiếu **policy-id** fail-closed nay hoạt động được — trước đây trường rỗng làm LAMP thật cũng bị chặn.
>
> `magic_policy_id` rỗng là **đúng theo thiết kế** — MAGIC là tài khoản trong vault, không có policy-id. Client KHÔNG được coi trường rỗng này là lỗi cấu hình.
>
> **JWKS — lỗi 400 đã vá, chỉ còn việc ops.** Số đo thô 2026-09-08 trên prod:
>
> ```
> GET https://api.phoenixkey.me/api/v1/.well-known/jwks.json → 200
>     {"keys":[{"kty":"OKP","crv":"Ed25519","x":"…","use":"sig","alg":"EdDSA","kid":"phoenixkey-ed25519-1"}]}
> GET https://api.phoenixkey.me/.well-known/jwks.json         → 404
> ```
>
> Phần **400** (CORS — `allowCredentials=true` không đi cùng `allowedOrigins="*"`,
> chặn cả gọi server-to-server) ĐÃ LỖI THỜI, vá ở Database **PR #123 merge
> 2026-08-05**. Phần còn đúng: đường **gốc miền** vẫn trả **404** vì
> `context-path=/api/v1`, RFC 8615 thì muốn `.well-known` ở gốc — cần nginx
> rewrite, việc ops, chưa làm. Client lấy khoá công khai issuer qua
> `GET /api/v1/.well-known/jwks.json`, và đó là mặc định của `AppTokenVerifier`
> kể từ đợt 2026-09-08 (trước đó mặc định trỏ gốc miền trần, tức đúng đường 404).

> **On-chain (tham chiếu):** 2-of-2 `controller_pkh ∧ device_pkh` đã canonical trong validator (`auth_logic.ak`, 463 test PASS) nhưng CHƯA re-apply vào deploy artifact — anchor/ví đang live là bản 1-of-1 cũ. `did_payment`/`did_stake`/`limit_meter_vault`/`activation_vault` compile+test xanh, phần lớn BUILT chưa deploy. Chỉ TAAD có UTxO thật trên Preview.

### Đăng nhập bằng eID quốc gia — hợp đồng cho integrator

Ba cửa, tất cả **công khai** (người gọi chưa đăng nhập theo đúng định nghĩa) và tất cả có **trần nhịp theo IP**.

**Luồng, và một ràng buộc lên phía client:**

```
1. Người dùng gõ khoá tra (số giấy tờ · số điện thoại · email · tên đăng nhập)
   → client KHÔNG gọi máy chủ. Không có endpoint nào cho bước này.
2. GET /identity/access/methods  → bày danh mục
3. POST /identity/access/eid/begin  → mở authorization_url, giữ state
4. POST /identity/access/eid/complete  → máy chủ mới trả lời có tài khoản hay không
```

**Bước 1 là ràng buộc, không phải gợi ý.** Một cửa "khoá này có tài khoản chưa" trả lời cho bất kỳ ai cầm một danh sách số căn cước — mà số căn cước Việt Nam 12 chữ số **có cấu trúc** (mã tỉnh · thế kỷ kèm giới · hai số năm sinh), nên biết tỉnh/giới/năm sinh của một mục tiêu thì chỉ còn khoảng `10⁶` ứng viên. Băm không cứu được chỗ này: ở cửa tra thì **chính máy chủ băm hộ người gọi**.

```
GET /identity/access/methods
→ { "code": 1000, "result": { "methods": [
      { "id": "device-biometric", "label_vi": "Sinh trắc trên thiết bị này",   "available": true },
      { "id": "guardian",         "label_vi": "Người bảo hộ đã chọn trước",    "available": true },
      { "id": "seed-phrase",      "label_vi": "Cụm 24 từ (nếu bạn đã tự lưu)", "available": true } ] } }
```

Danh sách **giống nhau cho mọi khoá tra**, kể cả khoá không ứng với tài khoản nào — chênh lệch giữa hai danh sách chính là cái bit mà bước 1 vừa giấu. Dòng `eid:<mã>` chỉ xuất hiện khi máy chủ đã khai một bộ chuyển đổi eID; **hôm nay chưa bản triển khai nào khai**, nên đáp trên có đúng ba dòng. Client phải dựng màn hình theo danh sách trả về, đừng gõ cứng bốn dòng.

```
POST /identity/access/eid/begin      { "provider": "vneid" }
→ { "provider", "authorization_url", "state", "expires_in_seconds" }
   503 (mã 2018) khi không có bộ chuyển đổi dùng được — gộp "chưa khai bộ nào" với "mã lạ"

POST /identity/access/eid/complete   { "provider", "state", "assertion" }
→ { "ticket", "expires_in_seconds", "next" }     next ∈ link-device | register
   401 (mã 2019) cho MỌI ca hỏng — hết hạn · state không khớp · bộ chuyển đổi bác
```

**`ticket` KHÔNG phải `session_token`.** Nó là một **vé yếu tố**: bằng chứng rằng một lượt eID vừa thành công và nó trỏ tới tài khoản nào. Nó **không mở được endpoint nào**, và đừng gửi nó trong header `Authorization`.

eID là **một** yếu tố. Tài khoản eID thì cơ quan nhà nước cấp lại được, còn DID thì không có nhánh xoá — nên eID một mình không đủ để giành quyền điều khiển một DID trên máy mới. Phép thử mà mọi thiết kế nối eID phải qua: *cơ quan cấp eID cấp lại tài khoản eID của một người — DID của họ ra sao?* Câu trả lời phải là **"không gì cả"**.

**Hôm nay vé chưa có bên tiêu.** Nối vé vào luồng lập phiên (yếu tố thứ hai cạnh khoá thiết bị) và vào luồng khôi phục trên máy mới là đợt sau. Client dựng được cả bốn bước ngay và cắm bên tiêu sau — **hợp đồng bốn bước không đổi**, nên không phải làm lại cấu trúc màn.

**Vì sao `next` phân biệt hai nhánh mà `/methods` thì không:** `/methods` chạy **trước** khi xác thực, nên một chênh lệch ở đó là một bit cho không. `complete` chạy **sau**, và người gọi vừa chứng minh được danh tính của chính chủ thể họ đang hỏi.

**Luồng tự thoái lui êm:** người **chưa có** tài khoản chọn eID, xác thực xong, nhận `next: "register"` và được mời tạo mới — mà một lượt eID thành công chính là thứ cần để tạo. Họ không mất bước nào; họ chỉ không được nghe câu *"số này chưa đăng ký"* ở bước 1, và câu đó vốn không giúp họ làm gì.

## 3. Identity & Data compliance (§3)

- **§3.1 DID root**: PhoenixKey DID = root danh tính; module khác KHÔNG redefine, chỉ tiêu thụ qua service API. Issuer-side EdDSA + `/.well-known/jwks.json` thuộc **đội backend** (Claude KHÔNG sửa PhoenixKey backend).
- **§3.2 INV-1**: store DID = single source of truth; mọi client (kể cả app native) ghi qua fabric API versioned + idempotency key. Client KHÔNG ghi data layer trực tiếp.
- **§3.4 INV-3**: on-chain (TAAD anchor) CHỈ chứa **hash/commitment/pointer** — KHÔNG PII/sinh trắc raw. PII + sinh trắc off-chain, store tại VN, erasable. Consent per-host. Capability cưỡng chế qua broker.
- **LoA (§3.1)**: chỉ DID sinh trắc gốc có quyền governance; DID liên kết host ngoài (LoA thấp) chỉ dùng tính năng.

## 4. Embed / kênh 3 (§5) — federation danh tính

- Bằng chứng danh tính sinh + ký TRONG app PhoenixKey gốc (Secure Enclave) hoặc QR challenge-response. **DID gốc/sinh trắc KHÔNG BAO GIỜ vào WebView host.**
- **Chuẩn (§5.1) đòi** token host nhận là **audience-bound + sender-constrained (DPoP), sống-ngắn**.
  Đây là mục tiêu của §5.1, **KHÔNG phải hiện trạng** — xem sửa ở mục 6 bên dưới.
- **Issuer-side mint EdDSA + JWKS: ĐÃ XONG** (`JwksController` live trên `main` PhoenixKey-Database từ trước nhánh này — `GET /api/v1/.well-known/jwks.json`, verify được qua `AppTokenVerifier` ở `src/verifier.ts`, test PASS). Dòng "blocker thuộc đội backend" ở bản trước ĐÃ LỖI THỜI — gỡ. **Blocker còn lại của kênh 3 là sender-constrained (DPoP)**, xem mục 6.

### 4.1 Đổi thẻ phiên lấy thẻ app — `client.auth.exchange()`

**Đừng đưa `session_token` cho app đối tác.** Đó là thẻ toàn quyền của người dùng, sống **24 giờ**: nó mở mọi endpoint của người đó — đọc ví, tạo yêu cầu ký, đổi tên và thu hồi thiết bị. Trao nó đi là trao trọn tài khoản trong một ngày, và không có đường thu lại ngoài việc bắt người dùng đăng nhập lại toàn hệ.

Thứ được trao đi phải là **`app_token`**: ràng vào **đúng một `aud`** (ServiceDID của app đích) và sống **15 phút** (`PHOENIXKEY_SSO_APP_TOKEN_TTL`, mặc định `15m`). App nhận không dùng nó ở nơi khác được, và nó tự chết rất nhanh.

```ts
const { appToken, expiresIn } = await client.auth.exchange({
  sessionToken: client.session.getSessionToken()!,
  aud: "did:phoenix:<b32-13>:<hex-64>",      // ServiceDID app đích, KHÔNG phải tên miền
  redirectUri: "https://partner.example/callback",
  // nonce: "…"                              // tuỳ chọn, ≤ 64 ký tự, chép vào claim `nonce`
});
```

Phía app đích verify bằng `AppTokenVerifier` (`@phoenixkeydid/phoenixkey-sdk/verifier`) — chữ ký Ed25519 theo JWKS, hạn dùng, và `aud`.

**Bốn điều dễ sai:**

1. **`redirect_uri` so khớp NGUYÊN CHUỖI** với một phần tử trong `serviceEndpoint[]` của DID Document thuộc `aud`. Máy chủ không chuẩn hoá — thừa/thiếu dấu `/` cuối là trượt. Sai ở đây trả `redirect_uri_mismatch` (400), là lỗi **cấu hình app đích**, không phải lỗi người dùng: cho đăng nhập lại không cứu được gì.
2. **Đừng viết cứng 900 giây.** Dùng `expiresIn` trả về. SDK đọc nó từ trường `expires_in` nếu máy chủ gửi, ngược lại từ claim `exp` mà chính máy chủ đã ký trong thẻ. Viết cứng thì ngày máy chủ đổi TTL, phía tích hợp hết hạn sai lúc mà không có gì báo.
3. **`session_token` đi trong THÂN yêu cầu POST**, không bao giờ trong chuỗi truy vấn. Tham số URL nằm lại trong lịch sử trình duyệt, trong header `Referer` gửi sang trang khác, và trong log truy cập của mọi proxy trên đường. `exchange()` chốt điều này bằng một bài kiểm.
4. **Có hạn mức lượt đổi trên mỗi `session_token`** (`rate_limited`, 429) — đổi khi cần, đừng đổi trong vòng lặp.

Mã lỗi phân biệt được, đều là `PhoenixKeyError`: `unauthorized` (401 — phiên chết/khoá bị thu hồi → đăng nhập lại) · `signature_invalid` (403 — thẻ hỏng/hết hạn) · `redirect_uri_mismatch` (400) · `service_did_not_found` (404 — `aud` chưa công bố endpoint nào) · `rate_limited` (429) · `enum_invalid_value` (400 — `aud` sai khuôn `did:phoenix:…`, `nonce` quá 64 ký tự).

> ⚠ **`app_token` là thẻ mang-là-dùng (bearer).** Chưa có ràng buộc sở-hữu-khoá (DPoP) — xem mục 6. Ai cầm được chuỗi thẻ thì dùng được thẻ, nguyên vẹn tới `exp`, không cần chứng minh gì thêm. Nên: **không ghi vào log**, không đặt vào URL, không cất `localStorage` — giữ trong bộ nhớ tiến trình, và xin thẻ mới thay vì kéo dài một thẻ.

**Ghim khoá ký (`pinnedJwkThumbprints`).** Mặc định `AppTokenVerifier` tin mọi khoá trong JWKS tải về. TLS kết thúc ở mép CDN: một CDN xấu hoặc bị ép có thể trả JWKS kèm một `kid` của kẻ tấn công, và kẻ đó tự đúc `app_token` cho bất kỳ DID nào. Ghim thumbprint RFC 7638 (SHA-256, base64url) của khoá bạn đã kiểm **ngoài băng** (không phải từ chính lượt tải HTTPS của verifier):

```bash
jq -cj '.keys[0] | {crv, kty, x}' jwks.json | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

```ts
const verifier = new AppTokenVerifier({ pinnedJwkThumbprints: ["<thumbprint>"] });
// hoặc tính trong mã: ed25519JwkThumbprint({ kty: "OKP", crv: "Ed25519", x })
```

Khoá nào thumbprint không có trong danh sách thì bị bỏ qua; thẻ có `kid` trỏ tới khoá đó bị từ chối với mã `jwks_key_not_pinned`, **không** chuyển sang khoá khác. Danh sách rỗng `[]` là cấu hình sai → ném lỗi ngay lúc khởi tạo (`invalid_pinned_thumbprints`). Không đặt tuỳ chọn thì giữ hành vi cũ, kèm đúng một `console.warn` mỗi instance (đổi nơi nhận bằng `onWarning`). Khi PhoenixKey xoay khoá ký: kiểm JWKS mới ngoài băng và thêm thumbprint mới vào danh sách TRƯỚC khi khoá cũ nghỉ.

### 4.2 Nối một trang web bên thứ ba — vòng đầy đủ

Năng lực: người dùng mở trang của bạn, quét QR bằng app PhoenixKey, duyệt bằng
sinh trắc, và trang của bạn có phiên — không mật khẩu, không chạm tới seed.

Bốn mắt, ba mắt nằm ở phía bạn:

```ts
// ── 1. Trang của bạn: đẩy người dùng sang PhoenixKey ────────────────────────
import { buildLoginUrl, createHandoffState } from "@phoenixkeydid/phoenixkey-sdk";

const state = createHandoffState();
sessionStorage.setItem("pk_state", state);
location.assign(buildLoginUrl({
  redirectUri: "https://app.cua-ban.com/callback",   // NGUYÊN VĂN, xem ràng buộc dưới
  state,
}));

// ── 2. phoenixkey.me lo phần giữa ───────────────────────────────────────────
//     init phiên → QR → điện thoại duyệt → SSE báo về → trang đăng nhập đổi
//     `session_token` lấy `app_token` rồi mới chuyển hướng. `session_token`
//     KHÔNG rời trang đăng nhập; chỉ `app_token` đi vào fragment URL của bạn.

// ── 3. Trang /callback của bạn: nhận, và XOÁ khỏi thanh địa chỉ ─────────────
import { consumeHandoff } from "@phoenixkeydid/phoenixkey-sdk";

const handoff = consumeHandoff({
  // Trình duyệt chưa cất `state` thì hàm ném `state_mismatch`.
  expectedState: sessionStorage.getItem("pk_state") ?? undefined,
});
if (handoff) {
  sessionStorage.removeItem("pk_state");
  await fetch("/api/dang-nhap", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ app_token: handoff.appToken }),   // sang MÁY CHỦ của bạn
  });
}

// ── 4. MÁY CHỦ của bạn kiểm thẻ, rồi mới tin ────────────────────────────────
import { AppTokenVerifier } from "@phoenixkeydid/phoenixkey-sdk/verifier";

const claims = await new AppTokenVerifier().verify(appToken, MY_SERVICE_DID);
// claims.sub = DID người dùng. ĐÂY mới là nguồn đáng tin — không phải
// `handoff.userDid`, thứ chưa có chữ ký nào bảo vệ.

// `verify()` chỉ kiểm chữ ký, hạn và `aud`. Hai phép kiểm sau là việc của bạn:
// (a) thẻ có `gid` là thẻ uỷ quyền xuyên ứng dụng, KHÔNG phải một lượt đăng nhập
if (claims.gid !== undefined) throw new Error("thẻ uỷ quyền, không phải đăng nhập");
// (b) mỗi thẻ đăng nhập một lần: nhớ `jti` tới `exp`, từ chối lần thứ hai
if (!claims.jti || !(await rememberOnce(claims.jti, claims.exp))) {
  throw new Error("thẻ thiếu jti hoặc đã dùng");
}
```

`rememberOnce(jti, exp)` là hàm của bạn: ghi `jti` nếu chưa có và trả `true`, đã có
thì trả `false`, trong **một** bước nguyên tử (Redis `SET … NX EXAT <exp + 60>`, dư 60
giây phòng đồng hồ Redis chạy nhanh hơn máy chủ của bạn, hoặc cột `UNIQUE` trong cơ
sở dữ liệu). Bỏ (a) thì một ứng dụng khác mà người dùng từng liên
kết có thể đăng nhập thay họ khi họ không duyệt gì trên điện thoại. Bỏ (b) thì ai
nhặt được thẻ còn dùng lại được tới 15 phút. Mẫu `signIn` đủ mọi phép kiểm (thêm
`iss`, `subject_type`, quyền theo `key_role`) ở
[README, mục 3](README.md#3-verify-the-app_token-your-server); bản Python ở
[python/README.md](python/README.md#verify-an-app_token).

> **⚠ Đổi từ 0.7.0 — phá vỡ tương thích.** Tham số thứ hai (`MY_SERVICE_DID`)
> nay **bắt buộc**. Trước đó nó tuỳ chọn, và bỏ quên là tắt luôn phép kiểm
> `aud` mà không có cảnh báo nào — trình biên dịch im, thời gian chạy im.
>
> Vì sao điều đó nguy hiểm: một thẻ được đúc cho **một** dịch vụ. Không kiểm
> `aud`, máy chủ của bạn nhận cả thẻ đúc cho dịch vụ khác. Kẻ tấn công dựng
> một dịch vụ của chính nó, dụ người dùng đăng nhập vào đó, rồi mang thẻ thu
> được sang máy chủ của bạn — và đăng nhập với tư cách người dùng đó.
>
> Nâng cấp: truyền ServiceDID của bạn. Nếu bạn thật sự có ràng buộc khác thay
> thế và muốn bỏ phép kiểm, gọi `verifyWithoutAudience(appToken)` — đặt tên
> như vậy để người đọc chỗ gọi nhìn thấy phép kiểm đang tắt, thay vì phải đoán
> từ một tham số vắng mặt.

**Hai điều kiện tiên quyết. Mỗi điều sai theo một kiểu khác nhau, nên tìm dấu vết ở chỗ khác nhau.**

phoenixkey.me kiểm điều 2 trước, rồi mới gọi bước đổi thẻ (nơi máy chủ kiểm
điều 1). Sai cả hai thì người dùng chỉ thấy lỗi của điều 2; sửa xong điều 2,
lỗi của điều 1 mới lộ ra — đó không phải lỗi mới.

1. `redirectUri` phải khớp **nguyên chuỗi** một phần tử trong `serviceEndpoint[]`
   của DID Document thuộc ServiceDID của bạn. Máy chủ so chuỗi, không chuẩn
   hoá — thừa hay thiếu một dấu `/` cuối là trượt. Khai bằng
   `POST /identity/{did}/services` (Bearer của chính DID đó), và mục khai phải
   mang `type: "SsoRedirect"`. Máy chủ chỉ đọc mục loại này cho bước đổi thẻ;
   một mục loại khác (ví dụ `WebSessionOrigin`) trỏ tới đúng callback vẫn
   không được tính.
   **Sai điều này ⟹ máy chủ PhoenixKey từ chối bước đổi thẻ**, theo một trong
   ba mã:
   - `service_did_not_found` (404): máy chủ không tìm được endpoint nào cho
     ServiceDID — DID không phân giải được hoặc đã bị vô hiệu (máy chủ giữ
     endpoint trong bộ đệm, hạn mặc định 1 giờ — `phoenixkey.sso.cache-ttl` —
     nên DID vừa bị vô hiệu có thể vẫn qua cho tới khi dòng đệm hết hạn; lượt
     sửa hoặc xoá mục qua `/identity/{did}/services` thì bỏ đệm ngay), DID chưa khai
     mục nào, hoặc có khai nhưng không mục nào mang `type: "SsoRedirect"`.
     Ca hay gặp nhất: ghi nhầm một DID cá nhân vào vế `=ServiceDID`. DID cá
     nhân không khai được mục `SsoRedirect` — lượt khai bị từ chối với mã
     `1333` (HTTP 400; `SERVICE_ENTRY_INVALID` là tên enum phía máy chủ, bên
     tích hợp chỉ thấy số; qua SDK là `err.code === "http_400"`,
     `err.rawCode === 1333`) — nên nó không có endpoint nào và rơi vào ca này.
     Cách sửa là dùng đúng ServiceDID, không phải khai thêm mục.
   - `redirect_uri_mismatch` (400): có mục `SsoRedirect`, nhưng không mục nào
     khớp nguyên chuỗi với `redirectUri`.
   - mã `1366` (403): DID trong `aud` không phải ServiceDID (máy chủ từ chối
     mọi loại khác `SERVICE`: cá nhân, tổ chức `ORG`, `AGENT`, `DEVICE`…, kể cả DID chưa có loại) nhưng
     vẫn có mục `SsoRedirect` — chỉ còn gặp với mục khai từ trước khi máy chủ
     chặn DID không phải ServiceDID khai `SsoRedirect`. Đăng nhập lại không
     cứu được: lỗi nằm ở `aud` phía ứng dụng.

   Trước mọi cổng, máy chủ kiểm HÌNH DẠNG yêu cầu: `aud` không khớp khuôn
   `did:phoenix:…` (chữ thường, hex), `nonce` quá 64 ký tự hoặc thiếu trường
   bắt buộc ⟹ `400` mã `9800` (`err.code === "enum_invalid_value"`), kể cả
   khi phiên đã hỏng — nên một `aud` gõ sai không bao giờ tới được ba mã ở
   trên. Sau các cổng của phiên (giới hạn tần suất, phiên hợp lệ, phiên từ khoá
   cùng máy), máy chủ kiểm theo thứ tự `service_did_not_found` → `1366` →
   `redirect_uri_mismatch`; dừng ở lỗi đầu tiên gặp. ServiceDID có endpoint ghim sẵn ở máy chủ (xem
   dưới) thì bỏ qua cổng `1366`.

   Trong luồng ở mục này, bước đổi thẻ do trang đăng nhập phoenixkey.me gọi,
   không phải mã của bạn. Vì vậy người dùng dừng lại ở trang đăng nhập
   phoenixkey.me với thông báo lỗi tương ứng, còn trang của bạn không nhận được
   lượt quay về nào và không có `PhoenixKeyError` nào để bắt. `PhoenixKeyError`
   mang các mã này chỉ xuất hiện khi chính bạn gọi `auth.exchange()`. Với mã
   `1366`, SDK chưa có tên riêng: `err.code` là `http_403`, nhận ca này bằng
   `err.rawCode === 1366`. Câu người
   dùng thấy:
   - `service_did_not_found`, `en`: "That app hasn't published a PhoenixKey identity yet, so there's nothing to hand your session to. Tell the app's team."
   - `service_did_not_found`, `vi`: "Ứng dụng đó chưa công bố danh tính PhoenixKey, không có chỗ nào để bàn giao phiên. Hãy báo đội làm ứng dụng."
   - `redirect_uri_mismatch`, `en`: "That app's callback address isn't listed in its PhoenixKey identity, so we stopped instead of handing over your session. Tell the app's team — signing in again won't fix it."
   - `redirect_uri_mismatch`, `vi`: "Địa chỉ gọi lại của ứng dụng đó không có trong danh tính PhoenixKey của nó, nên chúng tôi dừng lại thay vì bàn giao phiên của bạn. Hãy báo đội làm ứng dụng — đăng nhập lại không cứu được."
   - mã `1366`, `en`: "That app is set up with an identity that isn't registered as a service, so we stopped instead of handing over your session. Tell the app's team — signing in again won't fix it."
   - mã `1366`, `vi`: "Ứng dụng đó đang khai một danh tính không phải danh tính dịch vụ, nên chúng tôi dừng lại thay vì bàn giao phiên của bạn. Hãy báo đội làm ứng dụng — đăng nhập lại không cứu được."

   Gặp một trong các câu trên mà DID Document của bạn khai đúng ⟹ nhờ đội
   PhoenixKey kiểm hai chỗ. Một: vế DID trong mục cấu hình của origin bạn
   (điều 2) — mục đó gắn ServiceDID nào thì bước đổi thẻ hỏi về đúng DID đó.
   Hai: máy chủ có ghim sẵn endpoint cho ServiceDID của bạn trong cấu hình
   không — dòng ghim không bị làm mới, nên mục bạn khai qua API sẽ không có
   hiệu lực tới khi bỏ ghim. Với mã `1366` chỉ chỗ thứ nhất liên quan:
   ServiceDID có ghim thì không đi qua cổng này.
2. Origin của bạn phải nằm trong `NEXT_PUBLIC_ALLOWED_REDIRECT_ORIGINS` của bản
   dựng phoenixkey.me, theo văn phạm `origin=ServiceDID`. Đây là cấu hình lúc
   dựng phía PhoenixKey, không phải thứ máy khách khai được — nếu máy khách
   khai được `aud` thì cổng đối chiếu `serviceEndpoint[]` ở máy chủ mất hết ý
   nghĩa. Phép so là so `origin` (scheme + host + port) của `redirectUri` với
   từng mục cấu hình, không so cả đường dẫn. "Chưa được khai" nghĩa là một
   trong hai: origin không khớp mục nào trong cấu hình, hoặc mục của bạn có
   trong cấu hình nhưng bị bỏ vì sai văn phạm — thiếu vế `=ServiceDID` (văn
   phạm cũ chỉ ghi origin), vế DID sai khuôn `did:phoenix:…`, hoặc vế origin
   không đọc được thành URL. Khai `https://app.example.com` mà gọi từ cổng
   `:8443` hay từ `http://app.example.com` vẫn rơi vào ca này.
   **Sai điều này ⟹ KHÔNG có 400 và không có mã lỗi nào ở phía bạn.** Người
   dùng đăng nhập xong sẽ nằm lại ở `/dashboard` của phoenixkey.me, và trang
   của bạn không nhận được gì: không có lượt quay về `redirectUri`. Log máy chủ
   PhoenixKey có các bước của phiên đăng nhập nhưng không có dòng nào của bước
   đổi thẻ cho lượt này, vì bước đổi thẻ không hề
   được gọi — trang đăng nhập từ chối trước khi đổi thẻ. phoenixkey.me hiện
   thông báo lỗi khoá `errors.redirect_target_not_allowed` cho người dùng, và
   ghi origin bị từ chối vào console của trình duyệt. Câu người dùng thấy:
   - `en`: "The site you came from isn't approved to receive a PhoenixKey sign-in, so your session wasn't handed over. You are signed in to PhoenixKey — tell that site's team."
   - `vi`: "Trang bạn vừa rời chưa được phép nhận phiên đăng nhập PhoenixKey, nên phiên của bạn không được bàn giao. Bạn đã đăng nhập vào PhoenixKey — hãy báo đội làm trang đó."

   Origin được thêm bằng cách sửa cấu hình lúc dựng phoenixkey.me rồi dựng
   lại; chưa có đường tự đăng ký, nên vẫn phải liên hệ đội PhoenixKey.

Chẩn đoán nhanh: người dùng kẹt ở `/dashboard` sau khi bấm đăng nhập ⟹ kiểm
điều 2. Người dùng kẹt ở trang đăng nhập phoenixkey.me với một câu của điều 1
⟹ kiểm điều 1 (gồm cả mã `1366`, nay có câu riêng). Người dùng đăng nhập xong
vẫn bị báo "phiên đã hết hạn" và đăng nhập lại cũng vậy ⟹ xem mã lỗi trong
phản hồi của lời gọi đổi thẻ (tab Network của trình duyệt): `5312` là phiên
được lập bằng khoá liên kết cùng máy, loại khoá không được đổi thẻ cho ứng
dụng khác — mã này chưa có câu riêng nên hiện câu "phiên đã hết hạn".

Các câu trích ở trên chép từ tệp ngôn ngữ của PhoenixKey-Frontend
(`public/locales/{en,vi}/common.json`, khoá `errors.service_did_not_found`,
`errors.redirect_uri_mismatch`, `errors.redirect_target_not_allowed`,
`errors.unauthorized`, `errors.aud_not_service_did`) tại commit
`d65d1ff`; bản `ja`/`zh` có cùng khoá. Câu trên giao diện đổi thì đối chiếu lại
ở đó.

**Ba điều `src/sso.ts` giữ, và đừng gỡ:**

- Thẻ chỉ đọc từ **fragment**, không bao giờ từ chuỗi truy vấn. Query đi vào
  `Referer`, log proxy, log truy cập; fragment thì không rời trình duyệt.
- Fragment mang `session_token` / `linked_device_token` / `temp_token` ⇒ **ném**.
  Đó là thẻ rộng hơn `app_token` rất nhiều; gặp chúng nghĩa là máy chủ đầu kia
  đang chạy bản cũ. Nhận bừa là mang lỗ hổng của họ về nhà mình.
- `consumeHandoff` **xoá fragment** bằng `history.replaceState` ngay sau khi
  đọc — kể cả khi lượt bàn giao bị từ chối. Không xoá thì `app_token` nằm lại
  trong lịch sử trình duyệt, và nó là thẻ mang-là-dùng.

Bài kiểm ghim cả ba: `test/sso.test.ts` (có bảng đột biến ở cuối tệp). Bước 4 dùng
đúng `AppTokenVerifier` nói ở §4.1 bên trên.

## 5. Anchor on-chain đã deploy, và định danh token theo mạng

Deploy tx: `b22bc2077bd3e91d306faa6324d70083701b7d0ebda43e40e1a6943a9dc16c5b` (verify Blockfrost hash-at-index).
- `TAAD_ANCHOR_POLICY_ID` = `0f665f9967e5b735949e4def618b6b56cff9e18f0f74571303f49a3f`
- ⛔ `lamp_policy` (validator) = ~~`f1884536db71ba734e94d4aa451376d45fa49c24f03caaf1e5165408`~~ — **ĐÃ CHẾT, đừng dùng.** Dòng này từng ghi kèm chữ "(không đổi)" và chữ đó sai từ commit `82e9dcf` (2026-07-16). Đời kế của nó (`5e83cd3e…`) **cũng chết và bị cấm**: `mint_authorized` mở nhánh burn cho bất kỳ ai, trái bất biến "LAMP cố định 36 tỷ, KHÔNG burn" — nên cả module `lamp_policy` đã ra khỏi đường deploy từ 2026-09-14. Ai còn ghim một trong hai giá trị này sẽ đọc ra số dư 0 hoặc dựng giao dịch cho một tài sản không tồn tại — **hỏng dưới dạng "không thấy tiền", không phải dưới dạng lỗi**, nên không ai được cảnh báo. ⚠ Tên biến `LAMP_POLICY_ID` trong các tệp cấu hình mẫu trỏ tới **policy của TOKEN** (mục dưới), không phải hash validator này — hai thứ khác nhau mang tên gần giống.
- **tLAMP / LAMP token** — ⚠ **Không mạng nào ở đây cho bạn một giá trị vĩnh viễn, kể cả mainnet.** Đọc hết mục này trước khi viết dòng mã đầu tiên.

  Bản trước của dòng này ghi `7a1a7aed5ec47acc37b6fa82695c1219bf76895b505b01161367adf9` là *"canonical cả Preview+Preprod"*. **Câu đó sai ở cả hai mạng.** Đối chiếu sổ policy — kho công khai, ai cũng mở được: [`lampPolicies.ts:127`](https://github.com/MagicLampEco/LAMP/blob/1ef32ee0b168147781ef01dfd68cb1a01cf32623/Genesis/offchain/src/lampPolicies.ts#L127) và [`:235`](https://github.com/MagicLampEco/LAMP/blob/1ef32ee0b168147781ef01dfd68cb1a01cf32623/Genesis/offchain/src/lampPolicies.ts#L235) đều ghi `status: "SUPERSEDED"`. Nếu bạn đã chép giá trị đó, nó đang trỏ vào một đời token đã bị thay.

  ### Nguồn quyền uy — dùng cái này, đừng dùng bảng dưới

  Sổ policy là **nguồn duy nhất**. Nó công khai, đọc được không cần tài khoản:

  - Kho: [`MagicLampEco/LAMP`](https://github.com/MagicLampEco/LAMP) · tệp [`Genesis/offchain/src/lampPolicies.ts`](https://github.com/MagicLampEco/LAMP/blob/8b3a90fce138bee22ea8bba4bb4aa3454c15d251/Genesis/offchain/src/lampPolicies.ts)
  - Hàm cần gọi: `activeLampPolicyId(network)` — nó **ném** nếu mạng đó chưa có bản `ACTIVE`, thay vì trả một giá trị trông hợp lệ.
  - Đối chiếu nhanh không cần clone:
    ```bash
    curl -s https://raw.githubusercontent.com/MagicLampEco/LAMP/main/Genesis/offchain/src/lampPolicies.ts | grep -n 'policyId\|status'
    ```

  Bảng dưới là **bản chép**, đo tại commit [`64aaa439`](https://github.com/MagicLampEco/LAMP/commit/64aaa439e741648de3abba3219051d5eaa217aad) ngày 2026-09-27. Bản chép thì trôi — nếu nó lệch với sổ, **sổ đúng**.

  | mạng | policy id | tên tài sản | trạng thái |
  |---|---|---|---|
  | Preprod | `53bc12ade5ee24d43750b9560f152a54b48b804fab34dab810fb8743` | `744c414d50` | [`ACTIVE`](https://github.com/MagicLampEco/LAMP/blob/64aaa439e741648de3abba3219051d5eaa217aad/Genesis/offchain/src/lampPolicies.ts#L242) — **tạm thời**, xem dưới. Đời trước `8169b76c…` đã [`SUPERSEDED`](https://github.com/MagicLampEco/LAMP/blob/64aaa439e741648de3abba3219051d5eaa217aad/Genesis/offchain/src/lampPolicies.ts#L186) từ 2026-09-26 |
  | Preview | `7a1a7aed5ec47acc37b6fa82695c1219bf76895b505b01161367adf9` | `744c414d50` | [`SUPERSEDED`](https://github.com/MagicLampEco/LAMP/blob/64aaa439e741648de3abba3219051d5eaa217aad/Genesis/offchain/src/lampPolicies.ts#L278) — đời thay còn [`PENDING-MINT`](https://github.com/MagicLampEco/LAMP/blob/64aaa439e741648de3abba3219051d5eaa217aad/Genesis/offchain/src/lampPolicies.ts#L301) |
  | Mainnet | `55d3e01bb6c469e02665e4b6573ce65bbaf7a50ad2024e247eb180f0` | **`4c414d50`** ⚠ khác testnet | `ACTIVE` trong sổ, nhưng policy [**đã ĐÓNG 2026-09-27**](https://github.com/MagicLampEco/LAMP/blob/64aaa439e741648de3abba3219051d5eaa217aad/Genesis/offchain/src/lampPolicies.ts#L118): không đúc thêm được, toàn bộ 26,37 tỷ nằm vĩnh viễn ở `lock_vault`. **Không phải LAMP chính thức sẽ lưu hành** — policy chính thức trên mainnet chưa phát hành |

  ⚠ **`ACTIVE` ở đây KHÔNG nghĩa là ổn định.** Nó chỉ nghĩa là "bản đang dùng của mạng này, hôm nay". Preprod đã đi qua **bốn** đời policy id và ba đời đầu đều đã `SUPERSEDED`. Còn mainnet: sổ giữ `ACTIVE` chỉ vì chưa có bản thay thế, trong khi policy đó đã đóng hẳn — tx close-mint [`9d0724bd…`](https://cardanoscan.io/transaction/9d0724bd9865b14a6e77cf4495bdf73c41489689f38264e43e7ea2757dcff275) và close-lock [`8cb8e9ab…`](https://cardanoscan.io/transaction/8cb8e9abfe318d74cd5f4faaf6e28dd0dd7479e0231f181efa10a1c3bd7ebf9c). Không có mạng nào miễn trừ.

  ### ĐỌC thì được, NƯỚNG thì không — phân biệt này quyết định bạn có mất tiền hay không

  Hai cách dùng một policy id, hậu quả khác nhau hoàn toàn:

  - **ĐỌC** (lọc số dư, dựng tx chuyển) — đọc từ cấu hình lúc chạy. Policy đổi thì bạn sửa một biến môi trường và xong.
  - **NƯỚNG vào apply-param** của một validator (escrow, vault, khoá LAMP) — giá trị đi thẳng vào **script hash**, tức vào **địa chỉ**. Policy đổi thì địa chỉ đã tạo đóng băng: **không đường di trú tự động, không dòng lỗi nào lúc deploy**. Và LAMP **không burn** — tài sản rót vào một policy không ai giữ thì không ai lấy lại được.

  Đọc policy id từ biến môi trường rồi truyền chính biến đó vào `applyParamsToScript` **không phải là tuân thủ** — giá trị vẫn bị đông cứng. Nếu thiết kế của bạn cần nướng, hãy nướng một giá trị mà bạn kiểm soát vòng đời, đừng nướng giá trị này.

  ### Bốn bước lọc tài sản — thiếu bước nào cũng nhận nhầm

  Không có "token LAMP" theo tên. Chỉ có **đúng một cặp** được nhận, mỗi mạng một cặp:

  1. **Ghép trọn `unit`.** Blockfrost/Koios trả `unit = policy_id ‖ asset_name` **nối liền**, không tách hai trường. So trọn chuỗi đó. Đừng dùng `endsWith(assetName)` — nó khớp mọi policy.
  2. **Dùng hex, không dùng tên hiển thị.** `744c414d50` là hex của `tLAMP`, `4c414d50` là hex của `LAMP`. Nhiều API trả kèm trường tên đã giải mã — đừng so với trường đó.
  3. **Chuẩn hoá** `trim().toLowerCase()` cả hai vế trước khi so.
  4. **Fail-closed khi cấu hình rỗng.** `policyId ?? ""` ghép với asset name ra một `unit` trông hợp lệ và khớp nhầm. Thiếu biến thì **dừng và báo lỗi**, đừng chạy tiếp với chuỗi rỗng.

  Áp cả bốn bước cho **đầu ra** nữa — địa chỉ nhận và tiền thừa của tx bạn dựng — không chỉ cho bộ lọc đầu vào.

  Đây là **danh sách trắng một phần tử**, không phải danh sách đen. Đừng viết `if (biếtLàGiả) reject` — đúc một token trùng tên tốn khoảng 2 ADA và không cần quyền gì, nên tập cần chặn là vô hạn còn tập được nhận thì đúng một.

  ### Ba điều dễ hiểu nhầm

  - **Một policy id có thể xuất hiện trên hai mạng cùng lúc.** `7a1a7aed…` nằm ở cả Preview lẫn Preprod. Lý do: policy đó được dẫn ra từ chữ ký của ví triển khai, mà cùng một ví thì ký ở mạng nào cũng cho cùng kết quả. Hệ quả cho bạn: **policy id không phải là dấu hiệu phân biệt mạng**. Nếu đồ gá kiểm thử của bạn dựa vào nó để biết đang ở mạng nào, nó sẽ chạy chéo mạng mà không có gì báo.
  - **Token Preview bạn lấy từ faucet thuộc đời `SUPERSEDED`, và nó KHÔNG có trần cưỡng chế được.** Faucet Preview vẫn đang nhả token, nên "mắt thấy có token" không mâu thuẫn với "sổ ghi SUPERSEDED". Đời đó neo marker bằng chữ ký ví chứ không one-shot ⇒ người giữ khoá dựng lại được trạng thái cung với bộ đếm về 0 và đúc lại trọn hạn mức, hợp lệ theo đúng validator. Con số cung của nó là **lời hứa vận hành, không phải ràng buộc của chuỗi**. Dùng để thử luồng thì được; đừng để nó thành nguồn giá trị trong sản phẩm.
  - **Đơn vị.** `1 LAMP = 10⁶ oildrop`. Mọi số lượng trên chuỗi là oildrop. Đối chiếu một con số cung với "36 tỷ" mà quên đổi đơn vị sẽ lệch đúng 10⁶ và dẫn bạn tới kết luận sai về token nào là thật.

  Và cái bẫy ngược: một con số cung **khớp đúng** hạn mức cũng không chứng minh gì — ít nhất một policy trùng tên đang mang đúng con số đó. Chỉ cặp `(policy_id, asset_name)` mới quyết định.

Giao dịch minh hoạ khác: Wakeme 1001 tLAMP Preview `01139ba8af1f7556b70a82126aff7fd1b940bc8157c973b45e019e27c7870f16` — ⚠ đọc như **bằng chứng luồng Wakeme từng chạy**, đừng đọc như khuôn mẫu để chép: nó tiêu đời tLAMP Preview nay đã `SUPERSEDED`, đời mà bảng trên dặn đừng lấy làm nguồn giá trị.

## 6. Checklist tuân thủ (§8) — trạng thái PhoenixKey (silent)

**Manifest & Config**
- [x] Manifest silent hợp lệ; `capabilities` tối thiểu; `mergePolicy` khai rõ. `config.schema.json` **CHƯA có** (tệp không tồn tại trong kho SDK, đo 2026-10-12) — ô này chỉ ứng với phần manifest.
- [ ] Static capability scan ở Registry — chờ Registry.

**Identity & Data**
- [x] Ghi data qua fabric API + idempotency (INV-1). On-chain chỉ hash/commitment (TAAD anchor) (INV-3).
- [ ] Consent per-host + broker default-deny — **CHƯA có mã**: không có runtime broker trong SDK lẫn Database (đo 2026-10-12); hôm nay cưỡng chế bằng Bearer + `requireSelfDid`.

**Embed (kênh 3)**
- [x] Credential/biometric KHÔNG vào WebView (DID gốc/sinh trắc chỉ sống trong Secure Enclave / app gốc).
- [x] `app_token` (đổi qua `POST /auth/token/exchange`) audience-bound (`aud` = ServiceDID) + `nonce` (nếu caller truyền) + sống-ngắn (15 phút mặc định) — verify được qua JWKS (Ed25519, `GET /api/v1/.well-known/jwks.json`; đường trần `/.well-known/jwks.json` trả 404), xem `AppTokenVerifier` ở `src/verifier.ts`.
- [x] Issuer-side JWKS EdDSA — **đã xong** (xem trên; bản trước ghi đây là blocker của đội backend, nay đã lỗi thời — gỡ).
- [ ] **sender-constrained (DPoP) — CHƯA có.** `app_token` là **bearer thuần** ký EdDSA. Kiểm lại 2026-12-25 ở hàm đúc thẻ (`security/JwtServiceImpl.java`, `buildAppToken`, chung cho `mintAppToken` và `mintCrossAppToken`): trên mọi thẻ có `iss`, `sub`, `aud`, `type`, `jti`, `iat`, `exp`, `subject_type`; tuỳ chọn `nonce` (chỉ thẻ đăng nhập, khi caller truyền) / `key_id` / `key_role` / `scope` (khi `aud` được cấu hình quyền); `gid` chỉ có trên thẻ uỷ quyền chéo ứng dụng (`POST /auth/cross-app/session|refresh`), không bao giờ trên thẻ đăng nhập — bảng claim ở README mục "Sign in with PhoenixKey in 5 minutes". **Không claim nào mang bằng chứng sở-hữu-khoá** (không `cnf`/`jkt`, không đòi chữ ký DPoP kèm mỗi lượt gọi). Dòng này từng bị đánh dấu "[x]" (ghi nhầm là đã có DPoP) — đã sửa cho khớp mã và giữ nguyên.
  **Hệ quả cho bên tích hợp, không phải chuyện lý thuyết:** ai cầm được chuỗi thẻ thì dùng được thẻ, nguyên vẹn tới `exp`, không cần chứng minh gì thêm. Nghĩa là thẻ phải sống ngắn (15 phút, đừng nới), **không được ghi vào log** (log ứng dụng, log truy cập proxy, sự kiện analytics, báo cáo lỗi), không đặt vào URL — và cất trong bộ nhớ tiến trình chứ đừng `localStorage`. Cần track riêng nếu §5.1 bắt buộc DPoP trước khi mở kênh 3 rộng rãi cho integrator ngoài.

**Frontend** — N/A cho silent (không có màn feature; UI do module feature tiêu thụ capability, thuộc đội SuperApp / đội backend).

**Verify (bằng chứng thật)**
- [x] Mobile: `flutter analyze + test` xanh (ví 44/44, pool 41/41, staking 17, dApp 38, cargo 141-154 tuỳ nhánh) — PR Core #28-33.
- [x] On-chain: deploy 2 validator Preprod verify qua Blockfrost (tx `b22bc207…`).
- [ ] Backend `curl` endpoint thật — thuộc đội backend (PhoenixKey-Database).

**Registry & Governance** — [ ] chờ Registry permissionless + DAO hậu kiểm (§6).

---

## 7. Tham chiếu
- Chuẩn: `SuperApp/Specs/INTEGRATION-STANDARD.md` (v0.1).
- Spec PhoenixKey: `PhoenixKey-Specs/` (Whitepaper + 8 module Vi-Feat/Math/Tech).
- Code PR đợt 2026-07-14: Core #28-33, Validator #28-29, Database #56.

*Phoenix agent — 2026-07-14.*
