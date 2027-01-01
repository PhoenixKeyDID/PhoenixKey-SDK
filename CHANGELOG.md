# Changelog

Dạng đánh số: trước 1.0, thay đổi phá vỡ tương thích tăng số minor (tiền lệ: 0.6.1 → 0.7.0, #34).

## 0.14.0 — 2027-01-01

### Thêm

- `client.auth.startSameDevice()`, `client.auth.completeSameDevice()`, `takeSameDeviceCompletion()`: đăng nhập khi trang và ứng dụng ở cùng một điện thoại, đổi mã 6 chữ số ứng dụng hiện lấy thẻ. `temp_token` được cất ở `localStorage` theo `appId` cho tới khi hoàn tất, vì ứng dụng mở trang hoàn tất ở một thẻ trình duyệt mới. `startSameDevice` kiểm `scheme` và `localStorage` trước khi mở phiên; `scheme` mà trình duyệt tự xử lý (`https`, `javascript`, `data`…) bị từ chối.
- `client.auth.getPendingSameDeviceSid()`: `sid` của lượt đăng nhập còn chờ mã, để trang bị tải lại hiện tiếp ô nhập mã. Trả `null` khi không có hoặc đã hết hạn.
- `client.auth.completeSession()` và `initSession({ delivery })` cho bên tự giữ `temp_token`. Máy chủ không nhận `same_device` thì `initSession` ném `same_device_unsupported`, không trả về một phiên thường; với `delivery: "qr"` lỗi đó là `session_delivery_unsupported`. Phiên `same_device` thiếu `domain` ra `same_device_domain_missing`. Lời đáp mang cả `session_token` lẫn `app_token` ra `invalid_completion_response`.
- Tên cho các mã lỗi `1318`, `1418`, `1450`–`1454` ở `PhoenixKeyError.code`. Trước đây chúng ra `http_<status>`; số vẫn ở `rawCode`.
- Tên mạng trong thông điệp ký ngoài chuỗi. Ở `mainnet` và `preview`, byte được ký là `PHOENIXKEY_NET:<mạng>:` rồi tới thông điệp; ở `preprod` byte giữ nguyên. Hàm dùng chung: `wrapOffchainMessage` (TypeScript, có ở cả hai lối vào) và `wrap_offchain_message` (Python). Tên mạng lạ ra lỗi `offchain_network_unknown`; thông điệp đã mang tiền tố ra `offchain_already_wrapped`; thông điệp không phải `Uint8Array` (Python: `bytes`) ra `offchain_message_not_bytes`. Kết quả luôn là mảng mới, kể cả ở `preprod`.
- `PhoenixKeyVerifier` nhận `network` (TypeScript và Python), mặc định `preprod`. Chữ ký của mạng khác bị từ chối. Bật `acceptLegacyEnvelope` (Python: `accept_legacy_envelope`) với mạng khác `preprod` thì hàm dựng ném `legacy_envelope_preprod_only`: khuôn cũ chỉ có ở Preprod.
- `DeviceEnrollmentModule`, `buildDeviceProofMessage`, `buildDeviceClaimMessage` nhận tham số `network`, mặc định `preprod`. `DeviceEnrollmentModule` ném `offchain_network_unknown` ngay lúc dựng khi tên mạng lạ. Lệnh `phoenixkey device` có `--network`.
- `buildAssetMintChallenge` và `createAsset` nhận `network`: ngoài Preprod, tên mạng là trường thứ bảy của thông điệp và được gửi trong thân yêu cầu. `client.asset` lấy mạng từ `environment`; `request.network` khác `environment` thì `createAsset` ném `asset_network_mismatch` trước khi gửi.
- `environment` nhận thêm `"preview"`.

### Sửa

- `Balance.balance_carp` thành `balance_ring`, `WalletBalances.carp` thành `ring`: token này tên là RING và máy chủ chỉ phát tên đó. Phá vỡ tương thích ở mức kiểu; đơn vị không đổi (ringdrop, 10^9 = 1 RING). Phát hành SAU khi máy chủ đã phát tên mới: gặp máy chủ cũ thì `balance_ring` và `balances.ring` là `undefined`, `BigInt(undefined)` ném lỗi.
- Kiểu `W3CDIDDocument`: `verificationMethod`, `authentication`, `capabilityInvocation`, `assertionMethod` nay là tuỳ chọn. Máy chủ bỏ hẳn ba trường đầu khi DID không có khoá riêng (OrgDID, DID con tạo không kèm khoá) hoặc khi mọi khoá của nó đã bị thu hồi, ví dụ ngay sau khôi phục. Riêng OrgDID ký theo ngưỡng vẫn có `capabilityInvocation`, mang DID của các thành viên chứ không phải id khoá, kèm trường mới `authorityThreshold`: số thành viên tối thiểu phải cùng ký. Máy chủ bản cũ còn bỏ cả `assertionMethod`; vắng thì hiểu như mảng rỗng. Vì vậy mã đọc thẳng `verificationMethod[0]` hỏng lúc chạy. Mã TypeScript ở chế độ chặt phải xử lý ca vắng. Số minor tăng vì lý do này.
- `client.enrollment.getOffer()` ký theo khuôn V2: thêm giờ ký, gửi ở header `X-Device-Signed-At`. Máy chủ chỉ nhận chữ ký hỏi trạng thái khi giờ ký lệch giờ máy chủ không quá 120 giây, nên chữ ký bị chép lại hết dùng được sau khoảng đó; trước đây dùng được mãi. Thiết bị có đồng hồ lệch quá 120 giây nhận lỗi `device_offer_invalid`; lệnh `phoenixkey device` nhắc kiểm đồng hồ khi gặp lỗi này.
- `client.enrollment.reject()` nhận `{ offerId, ownerDid }` thay cho chuỗi `offerId`, và ký cả `ownerDid`: lời từ chối chỉ có hiệu lực với đúng chủ mà thiết bị đã thấy. Gọi theo dạng cũ thì ném lỗi trước khi ký. Số minor tăng vì lý do này.
- `DEVICE_OFFER_POLL_PREFIX`, `DEVICE_OFFER_REJECT_PREFIX` nay là nhãn `_V2:`. Mã tự dựng thông điệp bằng hai hằng này phải thêm trường `signed_at`, `owner_did`.
- `LoginSessionStatus.status` thêm `awaiting_completion`, `consumed`; thêm trường `app_token`. Mã TypeScript có `switch` phủ hết các trạng thái cần thêm hai nhánh này. Số minor tăng vì lý do này.
- `PhoenixKeyVerifier` (TypeScript và Python): đặt `phoenixkeyApiUrl` khác địa chỉ mặc định thì phải khai `network`, nếu không hàm dựng ném `verifier_network_required`. Trước đây không có trường này; nếu để mặc định `preprod`, bên trỏ vào máy chủ mainnet sẽ thấy mọi chữ ký đúng đều bị từ chối. Bên đang tự đặt địa chỉ phải thêm `network`. Số minor tăng vì lý do này.
- `environment` mặc định là `"preprod"`, trước đây là `"mainnet"`. Trước bản này giá trị đó chưa ảnh hưởng gì; nay `client.enrollment` ký theo nó. Ứng dụng đang gọi máy chủ Preprod mà ghi `environment: "mainnet"`, như mẫu cũ trong `README.md`, phải đổi thành `"preprod"`, nếu không lời xin ghép thiết bị bị từ chối.

## 0.13.0 — 2026-12-27

### Sửa

- `readHandoff`, `consumeHandoff`: truyền `expectedState` là `undefined` hoặc chuỗi rỗng nay ném `state_mismatch` khi URL có mang thẻ; trước đây phép đối chiếu bị bỏ qua. Trang nào nhận thẻ mà không tự khởi động lượt đăng nhập, và có truyền khoá này, sẽ bắt đầu nhận lỗi. Số minor tăng vì lý do này.
- `README.md`: mẫu trang callback không còn tự ném lỗi trước khi gọi `consumeHandoff`; ném trước thì thẻ nằm lại trên thanh địa chỉ.

## 0.12.0 — 2026-12-27

### Thêm

- `signature-codes.md`: sổ số `u16` cho mục đích ký (`0x0001` `AUTHENTICATE` … `0x0005` `KEY_AGREEMENT`) và bộ thuật toán khoá (`0x0301` `ED25519`, `0x0302` `ECDSA_P256`; `0x0303` `ED25519_MLDSA44` chỉ giữ chỗ). Số đã phát hành không đổi nghĩa, không dùng lại (#77).
- `INTEGRATION.md`: mẫu byte của các thông điệp phải ký khi tạo DID con, thêm hoặc xoay khoá, khôi phục và ghép thiết bị, kèm hai vectơ đối chiếu.
- Lệnh `phoenixkey device enroll` và `phoenixkey device status`: máy ảo, container, máy chạy CI hay máy chủ tự tạo khoá Ed25519, hiện mã QR và mã đối chiếu, chờ chủ nhận bằng ứng dụng rồi thành DeviceDID. `--owner` chỉ nhận đúng một chủ và không hỏi; không có `--owner` lẫn terminal thì lệnh dừng trước khi tạo khoá. Cần Node 18.3 trở lên. Ứng dụng phải có màn hình nhận thiết bị thì chủ mới nhận được.
- `client.enrollment` và các hàm `buildDeviceProofMessage`, `buildDeviceClaimMessage`, `buildDeviceEnrollmentLink`, `parseDeviceEnrollmentLink`, `deviceEnrollmentCheckCode` cho bên tự viết phần của thiết bị hoặc của ứng dụng.
- Tên cho các mã lỗi ghép thiết bị `5320`–`5322`, `5331`–`5335`, `5347` ở `PhoenixKeyError.code`. Trước đây chúng ra `http_<status>`; số vẫn ở `rawCode`.

### Sửa

- `ResilientSSE`: khi máy chủ từ chối luồng (4xx trừ 429), `onClose` nhận `PhoenixKeyError` có `status`, `code`, `rawCode`, `message`. Trước đây `onClose()` chạy không tham số, giống hệt lúc ứng dụng tự gọi `close()`, nên trang vẫn hiện mã QR đã hỏng. `onClose` nay chạy nhiều nhất một lần cho mỗi luồng; luồng còn thử lại thì chưa chạy. Thân lỗi không kết thúc trong 2 giây thì `onClose` nhận lỗi có `status`, `code: http_<status>` và `message: HTTP <status>`, không có mã của máy chủ ([#92](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/92)).
- `PhoenixKeyError.message` không còn rỗng hoặc sai kiểu khi máy chủ trả lỗi không kèm câu chữ: nay là `HTTP <status>`, thay cho `statusText` vốn luôn rỗng trên HTTP/2. Áp cho mọi lời gọi API, không riêng luồng SSE; lỗi nằm trong phản hồi HTTP 2xx thì câu dự phòng là `Unknown error`. Phép tra khoá của verifier (TypeScript và Python) cũng coi câu rỗng là không có câu, và dùng `PhoenixKey pubkey lookup failed: <status>` ([#92](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/92)).
- `method.md` mục 3: tên khoá trong tài liệu DID mẫu theo đúng máy chủ đang trả (`#device-key`, `#controller-key`), và `assertionMethod` trỏ `#controller-key`.
- `AppTokenVerifier` (TypeScript và Python): `jti` hoặc `gid` có mặt mà không phải chuỗi khác rỗng (số, đối tượng, mảng, `null`, `""`) nay làm cả token ra `malformed_token`. Trước đây `jti` sai kiểu bị bỏ lặng lẽ, bên chống dùng lại theo `jti` tưởng token không có mã; `gid: ""` được giữ nguyên, bên viết `if (claims.gid)` đọc nhầm thành lượt đăng nhập. Token do máy chủ PhoenixKey phát không đổi kết quả: `jti` luôn là UUID, và máy chủ từ chối phát `gid` trống.
- `INTEGRATION.md`: tạo DID người dùng theo ba bước `/identity/genesis/*`; `POST /identity/register` đã ngừng (410, mã `5211`).
- `INTEGRATION.md` mục 4.2 và `python/README.md`: mẫu nhận `app_token` thêm hai phép kiểm mà `verify()` không làm thay: từ chối thẻ có `gid` (thẻ uỷ quyền xuyên ứng dụng, không phải lượt đăng nhập) và từ chối `jti` thiếu hoặc đã dùng ([#82](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/82)).
- `signature-codes.md`: nói rõ `@noble/curves` luôn nhân hệ số 8 và không từ chối `R` bậc nhỏ, nên bên kiểm phải truyền `zip215: false` và tự thêm hai phép kiểm đó.
- `AppTokenVerifier` (TypeScript và Python): hai gói dùng chung một luật Ed25519 nghiêm (RFC 8032). TypeScript nay truyền `zip215: false` và kiểm phương trình không nhân hệ số 8; Python nay từ chối khoá công khai bậc nhỏ hoặc mã hoá không chính tắc. Thẻ do bộ ký Ed25519 chuẩn tạo ra, như máy chủ PhoenixKey, không bị ảnh hưởng. Có vectơ dùng chung mà phép kiểm TypeScript cũ từng nhận ([#84](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/84)).
- `INTEGRATION.md`: chữ ký sai khi ghép thiết bị không màn hình trả HTTP 400 mã `5320`, không phải 403 mã `2027`; tạo DID con do tổ chức ký ngưỡng làm chủ luôn đòi `new_key_signature` ([#84](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/84)).

### Phát hành

- Số minor tăng vì `AppTokenVerifier` từ chối các token `jti`/`gid` sai kiểu mà 0.11.0 còn nhận. Gói Python `phoenixkey-sdk` lên 0.4.0 (`pyproject.toml`, `__version__`, User-Agent) với cùng thay đổi đó và luật Ed25519 nghiêm.
- GitHub Releases là kênh phát hành duy nhất. Bỏ job `npm-public` khỏi `release.yml`; không job nào còn đọc secret của kho. `python-test` chờ `build` xong mới chạy.
- Phép kiểm "module trình duyệt không còn import" đọc cây cú pháp (`scripts/find-module-imports.cjs`) thay cho biểu thức chính quy. Bắt ``import(`x`)``, `import(biến)`; mọi chỗ dùng tên `require`, `createRequire`, `importScripts`, `Worker`, `SharedWorker`, `serviceWorker`, `addModule`, kể cả gán sang tên khác, bọc trong ngoặc hay viết thành khoá chuỗi hằng (`globalThis["require"]`); `import.meta.resolve`; và mọi lời gọi có `import.meta.url` ở bất kỳ đâu trong đối số thứ hai trở đi, kể cả bọc trong chuỗi mẫu hay lời gọi khác. Không bắt tên ghép lúc chạy, `import.meta.url` cất vào biến trước, `eval` hay thẻ `<script>` chèn vào trang. Tệp không đọc hoặc không phân tích được cho mã thoát 2, khác mã 1 của tệp còn import. CI của PR cũng dựng và kiểm module này, không đợi tới lúc phát hành (#80).
- `package.json` mang `"private": true`: `npm publish` gõ tay bị npm từ chối. Cài từ tarball của GitHub Releases không đổi.
- Bài kiểm workflow nhận thêm các đường đăng gói gián tiếp (`npm run release`, `semantic-release`, `lerna publish`, `changesets/action`, lệnh ngắt dòng bằng `\`), `toJSON(secrets)` và quyền `id-token`.
- Bài kiểm workflow đọc YAML đã phân tích: khối gập (`>`) được đọc thành một lệnh, chú thích bị bỏ qua, `id-token: none` không còn bị báo. Bắt thêm `npx np` và lệnh đăng gói giấu trong script của `package.json` hoặc trong `scripts/`. Phép tìm secret chạy trong thời gian tuyến tính và không bị `}}` nằm trong chuỗi hằng đánh lừa ([#84](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/84)).
- Mức tối thiểu của `@noble/curves` nâng từ 1.6.0 lên 1.9.7, bản mà luật Ed25519 nghiêm đã được kiểm. `js-yaml` khai thẳng trong `devDependencies` ([#87](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/87)).
- Bài kiểm workflow đọc thêm `.github/actions`, tên job, `pnpx np`, `np` trong dấu backtick hay `$(…)`, `secrets: inherit` viết hoa và secret nằm ở khoá YAML ([#87](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/87)).
- Bài kiểm workflow đọc thêm action cục bộ nằm ngoài `.github/actions` (gọi bằng `uses: ./…`) cùng tệp khai ở `main`, `pre`, `post`, `image` của nó, và `np` sau từ khoá shell, phép gán biến, `sudo`, `env`, `bash -c` hay `node_modules/.bin/`. Tệp mà một lệnh `run:` gọi tới ở ngoài thư mục của action và ngoài `scripts/` thì không được đọc ([#89](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/issues/89)).
- Bỏ `.npmrc` của kho (trỏ GitHub Packages): không phụ thuộc nào nằm trong scope đó.
- Bỏ `bun.lock`: CI và bản phát hành chỉ cài từ `package-lock.json`.

## 0.11.0 — 2026-12-25

### Thêm

- Cài không cần token: mỗi bản phát hành trên GitHub Releases mang gói npm dạng tarball (`phoenixkey-sdk.tgz`, cài bằng `npm install <địa chỉ>`), một ES module tự đủ cho trình duyệt (`phoenixkey-sdk.browser.mjs`), `SHA256SUMS` và giá trị SRI của module đó (`integrity.txt`). Workflow `.github/workflows/release.yml` chạy khi đẩy thẻ `v<version>` trùng `package.json`; các tệp dựng bằng `scripts/release-assets.sh`. Bốn job, mỗi job một runner GitHub dùng một lần: `build` cài (`npm ci`), kiểm, dựng (chạy mã phụ thuộc npm, chỉ có quyền đọc, không cài gói pip nào); `python-test` chạy pytest của client Python ở runner riêng, không tải lên tệp nào, bản phát hành chờ nó xanh; `github-release` giữ quyền ghi, chỉ tải tệp `build` đã dựng rồi phát hành, không chạy mã phụ thuộc; `npm-public` (chỉ chạy khi kho có secret `NPM_TOKEN`) đăng đúng tarball đã kiểm sau khi so với `SHA256SUMS` tải từ Release, kèm npm provenance. `SHA256SUMS` phủ cả `integrity.txt`. `package-lock.json` nay nằm trong git; CI và bản phát hành cài bằng `npm ci --ignore-scripts`, nên module trình duyệt nhúng đúng bản phụ thuộc đã khoá.
- Gói Python `phoenixkey-sdk` lên 0.3.0 (`pyproject.toml`, `__version__`, User-Agent), mang các thay đổi `AppTokenVerifier` ở trên.
- `AppTokenVerifier` (TypeScript và Python) trả thêm `jti`, `subject_type` và `scope` khi token mang chúng (chuỗi; kiểu khác bị bỏ). Không đổi phép kiểm nào. Máy chủ đặt `jti` và `subject_type` trên mọi `app_token`; bên tích hợp dùng `jti` để từ chối dùng lại một token trong hạn của nó.
- `AppTokenVerifier` (TypeScript và Python) trả thêm `gid` (chuỗi). `gid` có mặt mà không phải chuỗi (số, đối tượng, mảng, `null`) làm cả token ra `malformed_token`, không bị bỏ như các claim tuỳ chọn khác: bỏ đi thì một thẻ uỷ quyền chéo ứng dụng qua lọt phép kiểm `gid !== undefined` như một lượt đăng nhập. Máy chủ chỉ đặt `gid` trên thẻ uỷ quyền chéo ứng dụng (`POST /auth/cross-app/session|refresh`, không có `nonce`), không bao giờ trên thẻ đăng nhập người dùng vừa duyệt trên điện thoại. Ứng dụng cần một lượt đăng nhập thật phải từ chối thẻ có `gid`; README nêu cách thu hồi grant. Trường Python `gid` thêm ở cuối dataclass, mặc định `None`.
- README: mục "Sign in with PhoenixKey in 5 minutes" (khai ServiceDID và origin, nút, trang callback, kiểm `app_token` phía máy chủ kèm bảng claim).

### Sửa

- `AuthModule.initSession()`, `getStatus()` và `openStream()` nay gọi với `credentials: "include"`. Máy chủ ràng phiên do trình duyệt mở với cookie `pk_session_binding` đặt ở `init`; API ở origin khác nên thiếu tuỳ chọn này thì trình duyệt không lưu và không gửi cookie, `status` và `stream` nhận 403 mã `1416`, và trang không bao giờ biết người dùng đã duyệt. Trang đăng nhập bằng QR riêng qua SDK cần nâng lên bản có thay đổi này. Các lời gọi khác không gửi cookie. Thay đổi này chỉ có tác dụng trong trình duyệt; máy chủ Node mở phiên với `origin` vẫn phải tự chuyển cookie (xem `INTEGRATION.md`). Mã `1416` và `1417` nay có tên trong `PhoenixKeyError.code`: `session_browser_binding_missing` và `session_browser_binding_mismatch` (trước là `http_403`).
- `AppTokenVerifier` (TypeScript): đoạn chữ ký không giải được base64url nay ném `PhoenixKeyError` mã `malformed_token`; trước đây `DOMException` của `atob` lọt ra ngoài, bên bắt lỗi theo `PhoenixKeyError` không bắt được. Bản Python vốn đã trả mã này.
- `AppTokenVerifier` (TypeScript và Python): các đoạn của `app_token` và `x` của JWK chỉ nhận base64url chuẩn (RFC 7515): không đệm `=`, không khoảng trắng, không `+` hay `/`, bit thừa cuối phải bằng 0. Trước đây một chữ ký có nhiều cách viết đều được nhận, và hai bản SDK nhận khác nhau khi có khoảng trắng. Token viết sai dạng nay ra `malformed_token`; `x` sai dạng ra `jwks_key_not_found` (bản TypeScript trước đây để lọt `DOMException`). **Cần soát khi nâng cấp.** Bên phát hành token hoặc JWKS còn ghi `=` ở cuối đoạn sẽ bị từ chối; máy chủ PhoenixKey không ghi `=`.
- `AppTokenVerifier` (TypeScript và Python): JWK có `x` không đủ đúng 32 byte nay ra `jwks_key_not_found`; trước đây ra `signature_invalid`, tức báo chữ ký sai trong khi khoá công bố hỏng. `x` đủ 32 byte nhưng không phải một điểm trên đường cong vẫn ra `signature_invalid`.
- `AppTokenVerifier` và `ed25519JwkThumbprint` (TypeScript): môi trường chạy không có `atob`/`btoa` lẫn `Buffer` nay ra mã `base64_unavailable`; trước đây ra `malformed_token` hoặc `TypeError`, tức đổ lỗi cho token.
- `AppTokenVerifier.verify()` (TypeScript và Python): khi `aud` là mảng, `claims.aud` nay là đúng audience đã khớp với `expectedAud`; trước đây luôn là phần tử đầu, có thể là dịch vụ khác. `verifyWithoutAudience()` không đổi: trả phần tử đầu, chưa kiểm.
- `AppTokenVerifier` (TypeScript): header hoặc payload là JSON `null`, số, chuỗi hay mảng nay ra `malformed_token`. Trước đây `null` làm lọt `TypeError` trần, kể cả khi token không có chữ ký đúng; số và mảng ra `unsupported_alg` hoặc `token_expired`.
- `AppTokenVerifier` (TypeScript): header hoặc payload có BOM ở đầu, hoặc có byte UTF-8 hỏng, nay ra `malformed_token`; trước đây byte hỏng bị thay bằng `U+FFFD` rồi token vẫn được nhận. `kid` không phải chuỗi ra `jwks_key_not_found`. Phần tử không phải đối tượng trong `keys` của JWKS bị bỏ qua, không còn làm hỏng lượt kiểm. Cả ba khớp với bản Python.
- Thông báo của `base64_unavailable` (TypeScript) nay nêu đủ cả `atob` lẫn `btoa`.
- `INTEGRATION.md`: trang đăng nhập phoenixkey.me nay có câu riêng cho mã `1366`; tài liệu chép câu `en` và `vi`, bỏ đoạn nói trang hiện "Phiên đã hết hạn".

## 0.10.0

### Sửa

- `AuthModule.initSession(opts?: { origin?: string })`: gửi header `Origin` khi có `origin` (Node/server; trình duyệt tự gắn Origin nên tuỳ chọn không được gửi ở đó). `origin` phải là `https://host[:port]` không path, sai dạng thì ném lỗi trước khi đi mạng. **Vì sao.** Máy chủ (PhoenixKey-Database #835) chỉ cho phiên `init` không `Origin` được approve với `domain` = `app.phoenixkey.self`; domain khác nhận mã 1316 `SESSION_DOMAIN_MISMATCH`, trong khi `buildQrPayload` dùng `config.domain` làm `dom` ⟹ tích hợp máy chủ Node theo tài liệu cũ nhận 1316.

- Thêm tệp `LICENSE` (MIT) khớp với `license` ở `package.json` và dòng `License: MIT.` ở README; trước đó kho khai MIT mà không có tệp. Bỏ ba liên kết chết: README trỏ `PhoenixKey_Interface.md` (tệp không có ở kho nào công khai) nay trỏ `INTEGRATION.md`; `homepage` ở `package.json` và dòng `Docs:` ở `src/index.ts` trỏ `docs.phoenixkey.me` (không có bản ghi DNS) nay trỏ README của kho; `method.md` §7 bỏ năm dòng trỏ tới địa chỉ trả 404 hoặc kho không tồn tại. Chú thích ở `src/wallet.ts` đổi tên tổ chức cũ `MagicLampNetwork` thành `MagicLampEco`. Bài kiểm mới `test/repoMetadata.test.ts`.
- `INTEGRATION.md`, mục điều kiện redirect của SSO: sửa bốn chỗ còn lệch với máy chủ. (1) Mã `1366` áp cho mọi loại DID khác `SERVICE` (cá nhân, `ORG`, `AGENT`, `DEVICE`…), không chỉ DID cá nhân. (2) Lượt khai `SsoRedirect` của DID không phải ServiceDID bị từ chối với mã `1333` (HTTP 400); `SERVICE_ENTRY_INVALID` là tên enum phía máy chủ, qua SDK đọc bằng `err.code === "http_400"` và `err.rawCode === 1333`. (3) Bước kiểm hình dạng yêu cầu (`aud` sai khuôn, `nonce` quá 64 ký tự) chạy trước mọi cổng phiên và trả `400` mã `9800` (`enum_invalid_value`). (4) Bộ đệm endpoint có hạn mặc định 1 giờ (`phoenixkey.sso.cache-ttl`). Bài kiểm mới `test/integrationDocs.test.ts` ghim bốn câu này vào tài liệu; `test/tokenExchange.test.ts` ghim cách SDK trả mã `1366`, `1333`, `9800`.

### Đổi hành vi (thay đổi phá vỡ tương thích)

- Kiểu `W3CDIDDocument` (`IdentityModule.resolveDID()`, `ResolverModule`): `verificationMethod[].publicKeyHex` đổi thành `publicKeyMultibase`. Đây là tên thật trên dây: máy chủ xuất `publicKeyMultibase` (multibase `z` + base58btc của multicodec varint ‖ byte khoá, theo W3C DID Core) và không có `publicKeyHex` (`W3CVerificationMethod`, PhoenixKey-Database). Kiểu cũ khai sai; lúc chạy, trường `publicKeyHex` vốn không có. Thay đổi ở mức kiểu: chỗ nào đọc `vm.publicKeyHex` sẽ không biên dịch được nữa, và giá trị đọc ra trước đó vốn là `undefined`.
- `paymentKeyHashFromAddress` (`src/wallet.ts`) dùng bộ giải mã bech32 nội bộ chung (`src/internal/bech32.ts`) và nay từ chối địa chỉ có phần đệm không chuẩn (bit đệm khác 0 hoặc dư từ 5 bit trở lên) bằng lỗi (lớp `Bech32Error` nội bộ). Bộ giải mã cũng từ chối ký tự ngoài dải ASCII 33..126 (BIP-173): ký tự trông giống chữ cái như U+212A KELVIN SIGN, khi đổi chữ thường thành `k`, trước đây cho ra cùng địa chỉ. Trước đây cùng một địa chỉ có nhiều cách viết đều được nhận. Địa chỉ chuẩn không đổi kết quả.
- `PhoenixKeyVerifier`: mặc định `acceptLegacyEnvelope` đổi từ `true` sang `false`. `verifyAuthProof` chỉ nhận khuôn `PHOENIXKEY_RP_AUTH:v1`; khuôn cũ `${challenge}:${domain}:${timestamp}` bị bác (`valid: false`). **Vì sao.** Khuôn cũ không đơn ánh (`{challenge:"a", domain:"b:c"}` và `{challenge:"a:b", domain:"c"}` ra cùng chuỗi byte), nên nhận nó mặc định là mở đường dùng lại chữ ký giữa các bên tin cậy. **Việc cần làm.** Bên nào còn người ký khuôn cũ phải đặt `acceptLegacyEnvelope: true` tường minh trong lúc chuyển, và đo `VerifyResult.envelope === "legacy"` để biết khi nào tắt.
- SDK Python 0.2.0 (gói PyPI `phoenixkey-sdk`, trước là 0.1.0; `phoenixkey_sdk.PhoenixKeyVerifier`): cùng đổi, `accept_legacy_envelope` mặc định từ `True` sang `False`, để hai SDK không lệch nhau. Bên nào còn người ký khuôn cũ đặt `accept_legacy_envelope=True` tường minh trong lúc chuyển.

### Gỡ (thay đổi phá vỡ tương thích)

- Gỡ `WakemeModule.buildGetLamp()` và `submitGetLamp()` (hai đường lẻ `build` và `submit` ngay dưới `/wakeme/`, không có đoạn `activation/`) cùng hai kiểu `WakemeBuildRequest`, `WakemeBuildResponse` khỏi `src/wakeme.ts` và khỏi export của gói. `WakemeSubmitResponse` giữ lại (còn dùng cho `repinSubmit`).

### Thêm

- Added: giao diện công khai cho địa chỉ egg (`src/eggAddress.ts`): `encodeEnterpriseScriptAddress`, `assertEggAddressShape`, `isEggAddressShape`, `displayEggAddress`, lớp lỗi `EggAddressFormatError` (mã lỗi cố định `EggAddressErrorCode`) và kiểu `EggNetwork`, `EggAddress`, `EggAddressDisplay`. Chỉ mạng thử nghiệm (`"testnet"`, network id 0, dùng chung Preprod và Preview); `"mainnet"` ném `NETWORK_NOT_OPEN` (đóng cho tới khi băm script `egg_addr` được đóng băng). Hàm chỉ mã hoá thông tin xác thực đã có, kiểm HÌNH DẠNG địa chỉ CIP-19 loại 7 và dựng chuỗi hiển thị; không tự tính thông tin xác thực, không chứng minh địa chỉ thuộc về người gọi. `isEggAddressShape` trả `false` cho địa chỉ sai hình dạng, cho đầu vào không phải chuỗi (`INVALID_INPUT_TYPE`) và cho `"mainnet"` (`NETWORK_NOT_OPEN`, kể cả khi địa chỉ đúng hình dạng); `network` lạ (`BAD_NETWORK`) là lỗi lập trình và được ném ra. `displayEggAddress` kiểm mạng trước `index`: `"mainnet"` luôn là `NETWORK_NOT_OPEN`, mạng lạ luôn là `BAD_NETWORK`, không phụ thuộc `index`; `index` `-0` được trả về là `0`. `encodeEnterpriseScriptAddress` cũng kiểm mạng trước thông tin xác thực: mạng lạ luôn là `BAD_NETWORK` dù thông tin xác thực sai hay không phải chuỗi. Thông điệp lỗi nhúng giá trị `network` của bên gọi không bao giờ tự ném lỗi thô (đối tượng không prototype, `toString` ném lỗi, `Symbol`) và bị cắt ở 32 điểm mã kèm dấu `…` (không chẻ đôi cặp thay thế UTF-16); nhãn ngắn cũng được làm sạch: nửa cặp thay thế đứng lẻ (làm `encodeURIComponent(message)` ném `URIError`) và mọi ký tự làm gãy hay che một dòng log (ký tự điều khiển C0, DEL, C1 kể cả NEL; ký tự định dạng như đảo hướng U+202E, ký tự rộng 0; dấu tách dòng U+2028/U+2029) đều đổi thành U+FFFD; mọi đầu vào hỏng ra `EggAddressFormatError`, kể cả đối tượng `egg` có getter hoặc Proxy ném lỗi khi đọc trường (`INVALID_INPUT_TYPE`, lỗi gốc giữ ở `error.cause`). Việc đọc trường chạy TRƯỚC cổng mạng của `displayEggAddress`: một getter `index` ném lỗi ra `INVALID_INPUT_TYPE` ngay cả khi `network` là `"mainnet"` (không phải `NETWORK_NOT_OPEN`); thứ tự "mạng trước `index`" nói ở trên chỉ áp cho giá trị đã đọc xong. Chuỗi dài hơn 63 ký tự bị từ chối trước khi giải mã. `displayEggAddress` chỉ nhận `index` trong 0..0x7FFFFFFF (dải chỉ số hardened). Thông tin xác thực là băm script `egg_addr` đã áp tham số `(root_policy, commit)`, do bên gọi tính; thư viện lõi chỉ trả `commit` và `egg_pkh`, và `egg_pkh` (băm khoá) không được dùng làm thông tin xác thực.
- Added: `WakemeModule.buildActivation()` / `submitActivation()` (`POST /wakeme/activation/build`, `/wakeme/activation/submit`). Kiểu: `ActivationBuildRequest`, `ActivationBuildResponse`, `ActivationSubmitRequest`, `ActivationSubmitResponse`, `ActivationEligibilityTicket`, `ActivationBatchTx`, `ActivationOutRef`, `ActivationTxSummary`, `ActivationRingStatus`, `ActivationWitness`, `ActivationPresence`. Khoá trên dây là camelCase. `eligibilityTicket` tuỳ chọn.

**Vì sao.** Mỗi người chỉ kích hoạt Wakeme một lần, trong lô tạo DID; máy chủ gỡ hai đường lẻ (trả 404). Lối duy nhất là `/wakeme/activation/*`. Đường `/wakeme/repin/*` và `/wakeme/vault/*` giữ nguyên.

## 0.9.1

### Thêm

- Added: `WakemeModule.repinBuild` / `repinSubmit` (`POST /wakeme/repin/build`, `/wakeme/repin/submit`). Repin only works on v5b vaults; on v6 the service returns 9501. Kiểu mới: `RepinBuildRequest`, `RepinBuildResponse`; `repinSubmit` dùng lại `WakemeSubmitResponse`.

### Sửa

- `FeesModule.estimate()`, `NetworkModule.getNodes()` và `SupportModule.initSession()` nay gửi `Authorization: Bearer <session_token>`. Trước đây ba hàm gọi `GET /tx/estimate`, `GET /identity/nodes` và `POST /support/session/init` không kèm token, trong khi cả ba route đều nằm ngoài các danh sách công khai của `AuthRequiredInterceptor` (PhoenixKey-Database) ⟹ mọi lần gọi nhận **401** (mã 1304, "Missing Bearer token"; đo trên Preprod 2026-10-12 cho hai route đầu). Không có token thì mỗi hàm ném `Error("Not authenticated")`, không đi mạng.
- Docstring của `FeesModule.estimate()` từng ghi "Public — không cần auth"; đã sửa.
- Constructor của ba module nhận thêm tham số thứ hai `getSessionToken: () => string | null`, giống `WalletModule`. Dùng qua `PhoenixKeyClient` thì không phải làm gì: `client.fees`, `client.network`, `client.support` đã được nối sẵn với phiên. Chỉ ai tự `new FeesModule(baseUrl)` / `new NetworkModule(baseUrl)` / `new SupportModule(baseUrl)` mới phải truyền thêm getter.

## 0.9.0

### Sửa

- `WalletModule.getBalance()` nay gửi `Authorization: Bearer <session_token>`. Trước đây hàm gọi `GET /wallet/{did}/balance` không kèm token, trong khi máy chủ ép Bearer và chỉ cho đọc ví của chính DID trong phiên (`WalletController.balance` → `requireSelfDid`, PhoenixKey-Database `5a587312`) ⟹ mọi lần gọi đều nhận **401**. Không có token thì hàm ném `Error("Not authenticated")`, không đi mạng. `resolveOwnerPkh()` đi qua `getBalance()` nên cũng cần phiên của chính DID đó.
- `getBalance()` được đánh dấu `@deprecated`: route máy chủ là `@Deprecated(forRemoval = true)` và năm trường MAGIC của nó luôn là `0`/`""`.

### Thêm

- `WalletModule.getAll(did)` gọi `GET /wallet/{did}/all` (Bearer, chính chủ): cả ví Phoenix lẫn Standard, khối `magic` và khối LAMP trong két Wakeme trong một lần gọi. Xuất thêm các kiểu `WalletsAll`, `WalletEntry`, `WalletAddresses`, `WalletBalances`, `MagicAccount`, `MagicAbsentReason`, `VaultLamp`, `VaultAbsentReason`.

### Phá vỡ tương thích (mức kiểu)

- Kiểu `Balance`: `balance_lovelace`, `balance_lamp`, `balance_magic`, `magic_accrued` đổi từ `number` sang `string`, thêm `balance_carp: string`. Đây là hình thật trên dây: máy chủ serialize các số này thành chuỗi thập phân (`WalletDtos.BalanceResponse`, `ToStringSerializer`) vì LAMP tính bằng oildrop vượt `Number.MAX_SAFE_INTEGER`. Kiểu cũ khai sai; lúc chạy, các trường này vốn đã là chuỗi.

**Việc cần làm khi nâng cấp.** Chỗ nào làm toán trên các trường trên thì đổi sang `BigInt(value)`. Chỗ nào gọi `getBalance()` thì cấp `getSessionToken` cho client, hoặc chuyển sang `getAll()`.

## 0.8.0

### Gỡ (phá vỡ tương thích)

- Gỡ ba phương thức của `WakemeModule`: `quoteMagic()`, `checkoutMagic()`, `getMagicOrder()`.
- Gỡ bốn kiểu đi kèm khỏi `src/wakeme.ts` và khỏi export của gói: `WakemeMagicQuoteRequest`, `WakemeMagicQuote`, `WakemeMagicCheckout`, `WakemeMagicOrderStatus`.
- Gỡ `WalletModule.claimMagic()` (gọi `POST /wallet/magic/claim`) và kiểu `MagicClaimResult` (cả khỏi export của gói). Máy chủ luôn trả **410** mã `MAGIC_CLAIM_DEPRECATED` (1324) (`WalletController.magicVaultClaimGone`, PhoenixKey-Database `a3e2c2d`): MAGIC là tài khoản kế toán trong két, không đúc vào ví. Đọc số dư MAGIC qua `getBalance()` / `getVaultMagic()`.

**Vì sao.** Module GetMAGIC (mua CARP bằng tiền pháp định) đã bỏ khỏi hệ từ 2026-09-14. Cả ba đường mà ba hàm này gọi — `POST /wakeme/getmagic/quote`, `POST /wakeme/getmagic/checkout`, `GET /wakeme/getmagic/{orderId}` — nay luôn trả **410** với mã lỗi `GETMAGIC_MODULE_RETIRED` (1364) (`WakemeController`, PhoenixKey-Database). Hàm SDK nào gọi tới đó cũng hỏng ở phía người dùng; giữ chúng chỉ mời bên tích hợp dựng màn hình mua MAGIC cho một thứ không bao giờ quay lại.

**Nên dùng gì thay.** Không có thay thế; luồng MAGIC đi qua két MAGIC. Phần đọc MAGIC sinh từ số dư LAMP (`getVaultMagic()`, `getGenEntry()`) vẫn còn nguyên.

**Việc cần làm khi nâng cấp.** Xoá mọi chỗ gọi bốn hàm trên (`quoteMagic`, `checkoutMagic`, `getMagicOrder`, `claimMagic`) và mọi chỗ `import` năm kiểu trên. Bên còn ghim SDK ≤ 0.7.x sẽ nhận `PhoenixKeyError` mang `status: 410` từ máy chủ, không phải 404.
