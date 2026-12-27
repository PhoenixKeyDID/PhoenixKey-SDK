import { ResilientSSE } from "../src/sse";
import { PhoenixKeyError } from "../src/types";

const encoder = new TextEncoder();
let respond: () => Response;

beforeEach(() => {
  jest.spyOn(console, "warn").mockImplementation(() => {});
  jest.spyOn(globalThis, "fetch").mockImplementation((async () => respond()) as unknown as typeof fetch);
  // fetch-event-source reads these browser globals.
  (globalThis as { window?: unknown }).window = globalThis;
  (globalThis as { document?: unknown }).document = {
    hidden: false,
    addEventListener: () => {},
    removeEventListener: () => {},
  };
});

afterEach(() => {
  jest.useRealTimers();
  jest.restoreAllMocks();
  delete (globalThis as { window?: unknown }).window;
  delete (globalThis as { document?: unknown }).document;
});

function open() {
  const onClose = jest.fn();
  const onRetry = jest.fn();
  const stream = new ResilientSSE(
    { url: "/auth/session/s1/stream", sseBaseUrl: "https://api.example.test/api/v1" },
    { onMessage: () => {}, onClose, onRetry },
  );
  return { stream, onClose, onRetry };
}

/** A 403 whose body starts and never ends, as some proxies send. */
function unfinishedRefusal() {
  return new Response(new ReadableStream({ start: (c) => c.enqueue(encoder.encode("{")) }), {
    status: 403,
  });
}

function requestSignal(): AbortSignal | null | undefined {
  return (globalThis.fetch as unknown as jest.Mock).mock.calls[0][1]?.signal;
}

describe("ResilientSSE close reason", () => {
  it("passes the server's status, code and message when the stream is refused", async () => {
    respond = () =>
      new Response(JSON.stringify({ code: 1416, message: "Session belongs to another browser" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    const { stream, onClose, onRetry } = open();
    await stream.connect();

    expect(onRetry).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
    const error = onClose.mock.calls[0][0];
    expect(error).toBeInstanceOf(PhoenixKeyError);
    expect(error).toMatchObject({
      status: 403,
      rawCode: 1416,
      code: "session_browser_binding_missing",
      message: "Session belongs to another browser",
    });
  });

  it("still reports the status when the body is not JSON", async () => {
    respond = () => new Response("<html>gone</html>", { status: 410 });
    const { stream, onClose } = open();
    await stream.connect();
    expect(onClose.mock.calls[0][0]).toMatchObject({ status: 410, code: "http_410" });
  });

  it.each([
    ["an empty message", { code: 1416, message: "" }],
    ["a blank message", { code: 1416, message: "  " }],
    ["a message that is not a string", { code: 1416, message: { vi: "x" } }],
    ["no message", { code: 1416 }],
  ])("uses the status as the message when the server sends %s", async (_, body) => {
    respond = () => new Response(JSON.stringify(body), { status: 403 });
    const { stream, onClose } = open();
    await stream.connect();
    expect(onClose.mock.calls[0][0]).toMatchObject({ rawCode: 1416, message: "HTTP 403" });
  });

  it("reports the status when the error body never finishes, and drops the connection", async () => {
    jest.useFakeTimers();
    respond = () => unfinishedRefusal();
    const { stream, onClose } = open();
    const done = stream.connect();
    await jest.advanceTimersByTimeAsync(1999);
    expect(onClose).not.toHaveBeenCalled();
    await jest.advanceTimersByTimeAsync(1);
    await done;
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onClose.mock.calls[0][0]).toMatchObject({ status: 403, code: "http_403", message: "HTTP 403" });
    expect(requestSignal()?.aborted).toBe(true);
  });

  it("passes no error when the page closes while the error body is being read", async () => {
    jest.useFakeTimers();
    respond = () => unfinishedRefusal();
    const { stream, onClose } = open();
    const done = stream.connect();
    await jest.advanceTimersByTimeAsync(100);
    stream.close();
    await done;
    await jest.advanceTimersByTimeAsync(5000);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onClose.mock.calls[0][0]).toBeUndefined();
  });

  it("reports a refusal that comes after a retry", async () => {
    jest.useFakeTimers();
    const statuses = [503, 403];
    respond = () => new Response("{}", { status: statuses.shift() ?? 500 });
    const { stream, onClose, onRetry } = open();
    await stream.connect();
    expect(onRetry).toHaveBeenCalledTimes(1);
    await jest.advanceTimersByTimeAsync(1000);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onClose.mock.calls[0][0]).toMatchObject({ status: 403 });
    await jest.advanceTimersByTimeAsync(60_000);
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("does not fire onClose again when the page closes a refused stream", async () => {
    respond = () => new Response("{}", { status: 401 });
    const { stream, onClose } = open();
    await stream.connect();
    stream.close();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("passes no error when the caller closes a live stream", async () => {
    respond = () =>
      new Response(
        new ReadableStream({ start: (c) => c.enqueue(encoder.encode("data: {}\n\n")) }),
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      );
    const { stream, onClose } = open();
    void stream.connect();
    await new Promise((r) => setTimeout(r, 20));
    stream.close();
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onClose.mock.calls[0][0]).toBeUndefined();
  });

  it.each([429, 503])("retries on %i instead of closing", async (status) => {
    jest.useFakeTimers();
    respond = () => new Response("{}", { status });
    const { stream, onClose, onRetry } = open();
    await stream.connect();
    expect(onRetry).toHaveBeenCalledTimes(1);
    expect(onClose).not.toHaveBeenCalled();
    stream.close();
  });
});
