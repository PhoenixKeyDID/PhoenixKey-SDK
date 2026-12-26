/**
 * Ghim các câu của INTEGRATION.md §"Đổi thẻ phiên lấy thẻ app" về mã lỗi của
 * máy chủ. Bài kiểm đọc chính tệp tài liệu, nên sửa tài liệu mà bỏ một câu
 * này thì bài đỏ. Nguồn sự thật của từng câu nằm ở PhoenixKey-Database
 * (`TokenExchangeService`, `ErrorCode`, `SsoProperties`); bài này chỉ giữ cho
 * tài liệu không trôi về bản cũ.
 */

import { readFileSync } from "fs";
import { join } from "path";

const DOC = readFileSync(join(__dirname, "..", "INTEGRATION.md"), "utf8");

/** Cắt đoạn gạch đầu dòng bắt đầu bằng `marker` cho tới gạch đầu dòng kế (cùng cấp). */
function bullet(marker: string): string {
  const start = DOC.indexOf(marker);
  expect(start).toBeGreaterThanOrEqual(0);
  const rest = DOC.slice(start + marker.length);
  const next = rest.search(/\n {3}- |\n\n {3}\S/);
  return marker + (next === -1 ? rest : rest.slice(0, next));
}

describe("INTEGRATION.md — mã lỗi của bước đổi thẻ", () => {
  it("1366 nói đúng phạm vi: mọi loại không phải SERVICE, không chỉ DID cá nhân", () => {
    const b = bullet("   - mã `1366` (403)");
    expect(b).toMatch(/mọi loại khác `SERVICE`/);
    expect(b).toContain("`ORG`");
    expect(b).toContain("`AGENT`");
    expect(b).toContain("`DEVICE`");
    expect(b).not.toMatch(/chỉ còn gặp với DID cá nhân/);
  });

  it("1333: nêu mã số và status mà bên tích hợp thấy, không chỉ tên enum", () => {
    const b = bullet("   - `service_did_not_found` (404)");
    expect(b).toContain("`1333` (HTTP 400");
    expect(b).toContain("`SERVICE_ENTRY_INVALID` là tên enum");
    expect(b).toContain('err.code === "http_400"');
  });

  it("bước kiểm hình dạng yêu cầu (9800) được nêu và đứng trước đoạn thứ tự các cổng", () => {
    const shape = DOC.indexOf("kiểm HÌNH DẠNG yêu cầu");
    const order = DOC.indexOf("máy chủ kiểm theo thứ tự");
    expect(shape).toBeGreaterThan(0);
    expect(order).toBeGreaterThan(shape);
    expect(DOC.slice(shape, order)).toContain("`9800`");
    expect(DOC.slice(shape, order)).toContain('"enum_invalid_value"');
  });

  it("hạn bộ đệm endpoint: mặc định 1 giờ, tên khoá cấu hình", () => {
    const b = bullet("   - `service_did_not_found` (404)");
    expect(b).toContain("hạn mặc định 1 giờ");
    expect(b).toContain("`phoenixkey.sso.cache-ttl`");
  });

  it("1366 có câu riêng cho người dùng, không còn xếp vào ca \"phiên đã hết hạn\"", () => {
    expect(bullet("   - mã `1366`, `en`")).toContain("isn't registered as a service");
    expect(bullet("   - mã `1366`, `en`")).toContain("signing in again won't fix it");
    expect(bullet("   - mã `1366`, `vi`")).toContain("không phải danh tính dịch vụ");
    expect(bullet("   - mã `1366`, `vi`")).toContain("đăng nhập lại không cứu được");
    expect(bullet("   - mã `1366` (403)")).not.toMatch(/phiên đã hết hạn/i);
    const start = DOC.indexOf('vẫn bị báo "phiên đã hết hạn"');
    expect(start).toBeGreaterThan(0);
    const expired = DOC.slice(start, DOC.indexOf("\n\n", start));
    expect(expired).toContain("`5312`");
    expect(expired).not.toContain("1366");
  });
});
