/**
 * The `phoenixkey` command against a stand-in server that checks every device
 * signature the way the real one does, so a wrong message fails here.
 */

import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

import { ed25519 } from "@noble/curves/ed25519";

import { printable } from "../src/cli/enroll";
import { EXIT, renderQr, run, type Terminal } from "../src/cli/run";
import {
  buildDeviceProofMessage,
  DeviceEnrollmentModule,
  deviceEnrollmentCheckCode,
  parseDeviceEnrollmentLink,
} from "../src/enrollment";
import { canonicalMessage } from "../src/internal/canonicalMessage";

const OWNER = `did:phoenix:aaaaaaahomxng:${"11".repeat(32)}`;
const STRANGER = `did:phoenix:aaaaaaahomxng:${"22".repeat(32)}`;
const DEVICE = `did:phoenix:aaaaaaahomxng:${"33".repeat(32)}`;
const OFFER = "0123456789abcdef0123456789abcdef";

type Offer = { pub: string; cls: string; status: string; owner?: string; label?: string };

class Server {
  network = "preprod";
  offer: Offer | null = null;
  device: { pub: string; owner: string; status: string } | null = null;
  calls: string[] = [];
  /** Runs on each status poll, to play the owner. */
  onPoll: (poll: number, offer: Offer) => void = () => {};
  /** Returns a response instead of the normal one. */
  intercept: (route: string) => Response | null = () => null;
  /** How far this server's clock runs ahead of the machine's. */
  skewSeconds = 0;
  private polls = 0;

  private clockSeconds(): number {
    return Math.floor(Date.now() / 1000) + this.skewSeconds;
  }

  private bound(message: Uint8Array): Uint8Array {
    if (this.network === "preprod") return message;
    return new Uint8Array([...new TextEncoder().encode(`PHOENIXKEY_NET:${this.network}:`), ...message]);
  }

  private ok(result: unknown): Response {
    return new Response(JSON.stringify({ code: 1000, message: "ok", result }), { status: 200 });
  }

  static error(status: number, code: number, message = "refused"): Response {
    return new Response(JSON.stringify({ code, message }), { status });
  }

  async handle(url: string, init: RequestInit): Promise<Response> {
    const path = url.replace("https://api.example.test", "");
    const route = `${init.method} ${path.split("?")[0].replace(OFFER, "{id}").replace(encodeURIComponent(DEVICE), "{did}")}`;
    this.calls.push(route);
    const body = init.body ? JSON.parse(String(init.body)) : {};
    const header = (init.headers as Record<string, string>)["X-Device-Signature"];
    const fresh = body.expires_at > Date.now() / 1000 && body.expires_at <= Date.now() / 1000 + 600;

    if (route === "POST /device/enrollment-offers") {
      const message = buildDeviceProofMessage({
        ownerDid: "",
        deviceClass: body.device_class,
        keyType: body.key_type,
        publicKeyHex: body.device_pubkey,
        offerId: "",
        nonce: body.nonce,
        expiresAt: body.expires_at,
      });
      if (!fresh || !ed25519.verify(body.device_signature, this.bound(message), body.device_pubkey)) {
        return Server.error(400, 5320);
      }
      this.offer = { pub: body.device_pubkey, cls: body.device_class, status: "pending" };
      return this.ok({ offer_id: OFFER, short_code: "123", expires_at: new Date(Date.now() + 600_000).toISOString() });
    }
    if (route === "GET /device/enrollment-offers/{id}") {
      const signedAt = (init.headers as Record<string, string>)["X-Device-Signed-At"]!;
      const message = canonicalMessage("PHOENIXKEY_DEVICE_OFFER_POLL_V2:", [OFFER, signedAt]);
      if (
        Math.abs(Number(signedAt) - this.clockSeconds()) > 120 ||
        !ed25519.verify(header, this.bound(message), this.offer!.pub)
      ) {
        return Server.error(400, 5320);
      }
      this.onPoll(++this.polls, this.offer!);
      const cut = this.intercept(route);
      if (cut) return cut;
      const o = this.offer!;
      return this.ok({
        offer_id: OFFER,
        status: o.status,
        ...(o.owner ? { owner_did: o.owner, label: o.label } : {}),
        ...(o.status === "approved" ? { device_did: DEVICE } : {}),
      });
    }
    if (route === "POST /device/enrollment-offers/{id}/confirm") {
      const message = buildDeviceProofMessage({
        ownerDid: this.offer!.owner ?? "",
        deviceClass: this.offer!.cls,
        keyType: "ed25519",
        publicKeyHex: this.offer!.pub,
        offerId: OFFER,
        nonce: body.nonce,
        expiresAt: body.expires_at,
      });
      if (!fresh || !ed25519.verify(body.device_signature, this.bound(message), this.offer!.pub)) return Server.error(400, 5320);
      this.offer!.status = "approved";
      this.device = { pub: this.offer!.pub, owner: this.offer!.owner!, status: "active" };
      return this.intercept(route) ?? this.ok({ device_did: DEVICE, owner_did: this.offer!.owner });
    }
    if (route === "POST /device/enrollment-offers/{id}/reject") {
      const cut = this.intercept(route);
      if (cut) return cut;
      if (!ed25519.verify(header, this.bound(canonicalMessage("PHOENIXKEY_DEVICE_OFFER_REJECT_V2:", [OFFER, this.offer!.owner!])), this.offer!.pub)) {
        return Server.error(400, 5320);
      }
      this.offer!.status = "rejected";
      return this.ok(null);
    }
    if (route === "POST /device/lookup") {
      const cut = this.intercept(route);
      if (cut) return cut;
      const message = new TextEncoder().encode(
        `PHOENIXKEY_DEVICE_LOOKUP:${body.public_key_hex}:${body.expires_at}:${body.nonce}`,
      );
      if (!fresh || !ed25519.verify(body.signature_hex, this.bound(message), body.public_key_hex)) return Server.error(401, 5347);
      return this.device?.pub === body.public_key_hex
        ? this.ok({ device_did: DEVICE })
        : Server.error(404, 2002, "not found");
    }
    if (route === "GET /device/{did}/verify") {
      const owner = decodeURIComponent(path.split("owner_did=")[1]);
      return this.device?.owner === owner
        ? this.ok({
            match: true,
            status: this.device.status,
            key_type: "ed25519",
            device_pubkey: this.device.pub,
            owner_did: owner,
            revoked_at: null,
          })
        : this.ok({ match: false });
    }
    throw new Error(`unexpected call ${route}`);
  }
}

let dir: string;
let keyFile: string;
let server: Server;
let out: string;
let err: string;
let slept: number[];

const terminal = (askYesNo: Terminal["askYesNo"] = null): Terminal => ({
  out: (t) => void (out += t),
  err: (t) => void (err += t),
  showsQr: false,
  askYesNo,
  sleep: async (ms) => void slept.push(ms),
});

const cli = (args: string[], ask: Terminal["askYesNo"] = null): Promise<number> =>
  run([...args, "--key-file", keyFile, "--api", "https://api.example.test", "--json"], terminal(ask));

const claimedBy = (owner: string, label = "build box") => (poll: number, offer: Offer) => {
  if (poll === 2) Object.assign(offer, { status: "claimed", owner, label });
};

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "phoenixkey-cli-"));
  keyFile = join(dir, "state", "device.json");
  server = new Server();
  out = err = "";
  slept = [];
  jest
    .spyOn(globalThis, "fetch")
    .mockImplementation(((url: string, init: RequestInit) => server.handle(String(url), init)) as typeof fetch);
});

afterEach(() => {
  jest.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

describe("--network", () => {
  it("enrolls on a mainnet server when told so, and is refused without it", async () => {
    server.network = "mainnet";
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(server.offer).toBeNull();
    expect(await cli(["device", "enroll", "--owner", OWNER, "--network", "mainnet"])).toBe(EXIT.ok);
  });

  it("a signature for mainnet is refused by a Preprod server", async () => {
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER, "--network", "mainnet"])).toBe(EXIT.failed);
    expect(server.offer).toBeNull();
  });

  it.each(["Mainnet", "testnet", ""])("refuses the name %j before calling the server", async (name) => {
    expect(await cli(["device", "enroll", "--owner", OWNER, `--network=${name}`])).toBe(EXIT.usage);
    expect(server.calls).toEqual([]);
  });
});

describe("device enroll", () => {
  it("enrolls for the named owner, shows link and check code, and keeps the key private", async () => {
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER, "--class", "ci_runner"])).toBe(EXIT.ok);
    expect(JSON.parse(out)).toEqual({ status: "active", device_did: DEVICE, owner_did: OWNER });

    const link = parseDeviceEnrollmentLink(err.match(/phoenixkey:device-enroll\S+/)![0]);
    expect(link).toMatchObject({ offerId: OFFER, deviceClass: "ci_runner", publicKeyHex: server.device!.pub });
    expect(err).toContain(`Check code: ${deviceEnrollmentCheckCode(link)}`);

    const record = JSON.parse(readFileSync(keyFile, "utf8"));
    expect(record).toMatchObject({ device_did: DEVICE, owner_did: OWNER });
    expect(statSync(keyFile).mode & 0o777).toBe(0o600);
    expect(out + err).not.toContain(record.private_key_hex);
  });

  it("rejects anyone but the named owner, without asking", async () => {
    server.onPoll = claimedBy(STRANGER);
    const ask = jest.fn(async () => true);
    expect(await cli(["device", "enroll", "--owner", OWNER], ask)).toBe(EXIT.notEnrolled);
    expect(ask).not.toHaveBeenCalled();
    expect(JSON.parse(out)).toEqual({ status: "refused", claimed_by: STRANGER });
    expect(server.offer!.status).toBe("rejected");
    expect(server.device).toBeNull();
  });

  it("without --owner, the person at the terminal decides", async () => {
    server.onPoll = claimedBy(OWNER, "box\u001b[2J");
    const questions: string[] = [];
    expect(await cli(["device", "enroll"], async (q) => (questions.push(q), false))).toBe(EXIT.notEnrolled);
    expect(server.device).toBeNull();
    expect(questions).toHaveLength(1);
    expect(questions[0]).toContain(OWNER);
    expect(questions[0]).not.toContain("\u001b");

    server = new Server();
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll"], async () => true)).toBe(EXIT.ok);
  });

  it("without --owner and without a terminal, offers nothing and makes no key", async () => {
    expect(await cli(["device", "enroll"])).toBe(EXIT.usage);
    expect(server.calls).toEqual([]);
    expect(existsSync(keyFile)).toBe(false);
  });

  it("finishes when the confirm went through but its reply was lost", async () => {
    server.onPoll = claimedBy(OWNER);
    server.intercept = (route) => (route.endsWith("/confirm") ? Server.error(502, 9999) : null);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.ok);
    expect(server.calls.filter((c) => c.endsWith("/confirm"))).toHaveLength(1);
  });

  it.each([-180, -130, 130, 180])("says to check the clock when it is %i seconds off", async (skew) => {
    server.skewSeconds = skew;
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(server.device).toBeNull();
    expect(err).toContain("wrong by more than two minutes");
    expect(err).not.toContain("five minutes");
  });

  it("asks once: a refusal the server did not hear is sent again, not asked again", async () => {
    server.onPoll = claimedBy(STRANGER);
    let cuts = 0;
    server.intercept = (route) => (route.endsWith("/reject") && ++cuts === 1 ? Server.error(503, 9999) : null);
    const answers = [false, true];
    const ask = jest.fn(async () => answers.shift()!);
    expect(await cli(["device", "enroll"], ask)).toBe(EXIT.notEnrolled);
    expect(ask).toHaveBeenCalledTimes(1);
    expect(JSON.parse(out)).toEqual({ status: "refused", claimed_by: STRANGER });
    expect(server.offer!.status).toBe("rejected");
  });

  it("reports whom it refused when only the reply to the refusal was lost", async () => {
    server.onPoll = claimedBy(STRANGER);
    server.intercept = (route) => {
      if (!route.endsWith("/reject")) return null;
      server.offer!.status = "rejected";
      return Server.error(502, 9999);
    };
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.notEnrolled);
    expect(JSON.parse(out)).toEqual({ status: "refused", claimed_by: STRANGER });
  });

  it("does not call an unanswered confirmation expired", async () => {
    const real = Date.now.bind(Date);
    let ahead = 0;
    jest.spyOn(Date, "now").mockImplementation(() => real() + ahead);
    server.onPoll = (poll, offer) => void (poll >= 2 && Object.assign(offer, { status: "claimed", owner: OWNER }));
    server.intercept = (route) => (route.endsWith("/confirm") ? Server.error(503, 9999) : null);
    const term = { ...terminal(), sleep: async (ms: number) => void (ahead += ms) };
    const args = ["device", "enroll", "--owner", OWNER, "--key-file", keyFile, "--api", "https://api.example.test", "--json"];
    expect(await run(args, term)).toBe(EXIT.failed);
    expect(out).toBe("");
    expect(err).toContain("Run the command again to see whether it went through");
  });

  it("takes only a DID as the owner, and shows nothing else the server puts there", async () => {
    server.onPoll = claimedBy("\u001b[2Jdid:phoenix:x");
    const ask = jest.fn(async () => true);
    expect(await cli(["device", "enroll"], ask)).toBe(EXIT.failed);
    expect(ask).not.toHaveBeenCalled();
    expect(err).not.toContain("\u001b");
  });

  it("does not report a DeviceDID the server did not give", async () => {
    server.onPoll = claimedBy(OWNER);
    server.intercept = (route) =>
      route.endsWith("/confirm")
        ? new Response(JSON.stringify({ code: 1000, message: "ok", result: { owner_did: OWNER } }), { status: 200 })
        : null;
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(out).toBe("");
  });

  it("does not offer the key when the lookup answer has no DeviceDID in it", async () => {
    server.onPoll = (_poll, offer) => void (offer.status = "expired");
    await cli(["device", "enroll", "--owner", OWNER]);
    server.calls = [];
    server.intercept = (route) =>
      route === "POST /device/lookup"
        ? new Response(JSON.stringify({ code: 1000, message: "ok", result: {} }), { status: 200 })
        : null;
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(server.calls).toEqual(["POST /device/lookup"]);
  });

  it("sends nothing for a device class that no link can carry", async () => {
    const signer = { keyType: "ed25519" as const, publicKeyHex: "44".repeat(32), sign: () => "" };
    const api = new DeviceEnrollmentModule("https://api.example.test");
    await expect(api.createOffer(signer, "Bad Class")).rejects.toThrow("device class");
    expect(server.calls).toEqual([]);
  });

  it("does not accept an approval it never confirmed", async () => {
    server.onPoll = (_poll, offer) => void Object.assign(offer, { status: "approved", owner: OWNER });
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(JSON.parse(readFileSync(keyFile, "utf8")).device_did).toBeUndefined();
  });

  it("slows down while the server is failing, then recovers", async () => {
    server.onPoll = (poll, offer) => {
      if (poll === 4) Object.assign(offer, { status: "claimed", owner: OWNER, label: "x" });
      server.intercept = (route) => (route.startsWith("GET /device/enroll") && poll < 4 ? Server.error(503, 9999) : null);
    };
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.ok);
    expect(slept).toEqual([3000, 6000, 12000, 24000]);
  });

  it("stops when the offer expires", async () => {
    server.onPoll = (_poll, offer) => void (offer.status = "expired");
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.notEnrolled);
    expect(JSON.parse(out)).toEqual({ status: "expired" });
  });

  it("reuses its key on the next run and does not enroll twice", async () => {
    server.onPoll = (_poll, offer) => void (offer.status = "expired");
    await cli(["device", "enroll", "--owner", OWNER]);
    const first = JSON.parse(readFileSync(keyFile, "utf8")).public_key_hex;

    server.device = { pub: first, owner: OWNER, status: "active" };
    server.calls = [];
    out = "";
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.ok);
    expect(JSON.parse(out).device_did).toBe(DEVICE);
    expect(server.calls).not.toContain("POST /device/enrollment-offers");
    expect(JSON.parse(readFileSync(keyFile, "utf8")).public_key_hex).toBe(first);
  });

  it("does not offer the key when the server cannot say whether it is already in use", async () => {
    server.onPoll = (_poll, offer) => void (offer.status = "expired");
    await cli(["device", "enroll", "--owner", OWNER]);
    server.calls = [];
    server.intercept = (route) => (route === "POST /device/lookup" ? Server.error(503, 9999) : null);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(server.calls).toEqual(["POST /device/lookup"]);
  });
});

describe("device status", () => {
  const enroll = async (): Promise<void> => {
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.ok);
    out = "";
  };

  it("says not enrolled, and creates nothing", async () => {
    expect(await cli(["device", "status"])).toBe(EXIT.notEnrolled);
    expect(JSON.parse(out)).toEqual({ status: "not_enrolled" });
    expect(existsSync(keyFile)).toBe(false);
  });

  it("reports active, then revoked with a different exit code", async () => {
    await enroll();
    expect(await cli(["device", "status"])).toBe(EXIT.ok);
    server.device!.status = "revoked";
    out = "";
    expect(await cli(["device", "status"])).toBe(EXIT.notEnrolled);
    expect(JSON.parse(out).status).toBe("revoked");
  });

  it("fails when asked about another owner", async () => {
    await enroll();
    expect(await cli(["device", "status", "--owner", STRANGER])).toBe(EXIT.notEnrolled);
    expect(JSON.parse(out).status).toBe("other_owner");
  });

  it("is not active when the file names a device that has another key", async () => {
    await enroll();
    server.device!.pub = "55".repeat(32);
    expect(await cli(["device", "status"])).toBe(EXIT.failed);
    expect(out).toBe("");
    expect(err).toContain("this machine is not that device");
  });
});

describe("key file", () => {
  it("is written even when an interrupted run left its temporary file behind", async () => {
    mkdirSync(join(dir, "state"), { mode: 0o700 });
    writeFileSync(`${keyFile}.${process.pid}.tmp`, "half", { mode: 0o600 });
    server.onPoll = claimedBy(OWNER);
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.ok);
    expect(JSON.parse(readFileSync(keyFile, "utf8")).device_did).toBe(DEVICE);
    expect(statSync(keyFile).mode & 0o777).toBe(0o600);
    expect(readdirSync(join(dir, "state")).sort()).toEqual(["device.json", `device.json.${process.pid}.tmp`]);
  });

  it("refuses one that other users can read", async () => {
    server.onPoll = claimedBy(OWNER);
    await cli(["device", "enroll", "--owner", OWNER]);
    chmodSync(keyFile, 0o644);
    server.calls = [];
    expect(await cli(["device", "status"])).toBe(EXIT.failed);
    expect(err).toContain("chmod 600");
    expect(server.calls).toEqual([]);
  });

  it("refuses a damaged one and leaves it as it was", async () => {
    keyFile = join(dir, "device.json");
    writeFileSync(keyFile, "{}", { mode: 0o600 });
    expect(await cli(["device", "enroll", "--owner", OWNER])).toBe(EXIT.failed);
    expect(readFileSync(keyFile, "utf8")).toBe("{}");
  });
});

describe("usage", () => {
  it.each([
    [["device", "enrol"]],
    [[]],
    [["device", "enroll", "--owner", "did:phoenix:short"]],
    [["device", "enroll", "--class", "My Box"]],
    [["device", "enroll", "--unknown"]],
  ])("%j is refused with the usage text", async (args) => {
    expect(await cli(args)).toBe(EXIT.usage);
    expect(err).toContain("Exit codes:");
    expect(server.calls).toEqual([]);
  });

  it("sends device signatures over http to this machine only", async () => {
    const status = (api: string): Promise<number> =>
      run(["device", "status", "--key-file", keyFile, "--api", api], terminal());
    expect(await status("http://api.example.test")).toBe(EXIT.usage);
    expect(await status("http://localhost.example.test")).toBe(EXIT.usage);
    expect(await status("http://localhost:8080")).toBe(EXIT.notEnrolled);
  });

  it("--help goes to standard output", async () => {
    expect(await run(["--help"], terminal())).toBe(EXIT.ok);
    expect(out).toContain("phoenixkey device enroll");
  });
});

it("renderQr leaves a quiet zone of four modules and rows of equal width", () => {
  const lines = renderQr("phoenixkey:device-enroll?v=1")
    .split("\n")
    .map((l) => l.replace(/\u001b\[[0-9;]*m/g, ""));
  expect(new Set(lines.map((l) => l.length)).size).toBe(1);
  expect(lines.slice(0, 2).join("").trim()).toBe("");
  expect(lines.every((l) => l.startsWith("    ") && l.endsWith("    "))).toBe(true);
  expect(lines[2].slice(4, 11)).toBe("█▀▀▀▀▀█");
});

it("printable removes what could redraw a terminal or reverse text", () => {
  expect(printable("a\u001b[2J\u202eb\u2028c")).toBe("a?[2J?b?c");
  expect(printable("Máy dựng số 1")).toBe("Máy dựng số 1");
});
