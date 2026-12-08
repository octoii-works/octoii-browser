import {
  BridgeFailure, WIRE, type BridgeEvent, type BridgeFrame, type Method,
} from "./protocol.js";

type RequestHandler = (method: Method, params: unknown) => Promise<unknown>;

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

export class NativeLink {
  private port?: chrome.runtime.Port;
  private closing = false;
  private retry?: ReturnType<typeof setTimeout>;
  private backoff = 250;
  private serial = 0;
  private readonly pending = new Map<number, Pending>();

  constructor(
    private readonly origins: () => Promise<string[]>,
    private readonly dispatch: RequestHandler,
    private readonly onDisconnect: () => Promise<void>,
  ) {}

  get connected(): boolean {
    return this.port !== undefined;
  }

  start(): void {
    if (this.port || this.closing) return;
    clearTimeout(this.retry);
    this.closing = true;
    void this.connect();
  }

  event(event: BridgeEvent): void {
    const frame: BridgeFrame = { type: "event", event };
    if (this.fits(frame)) this.send(frame);
  }

  async validate(params: { scope: "granted" | "lending"; url: string } |
    { scope: "tab"; url: string; tab_id: number }): Promise<string> {
    const result = await this.request("validate.url", params);
    if (typeof result !== "string") throw new BridgeFailure({ code: "protocol", detail: "Invalid origin response" });
    return result;
  }

  private async connect(): Promise<void> {
    try {
      const allowedOrigins = await this.origins();
      const port = chrome.runtime.connectNative(WIRE.host);
      this.port = port;
      port.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        if (this.port !== port) return;
        this.port = undefined;
        for (const pending of this.pending.values()) pending.reject(this.disconnected());
        this.pending.clear();
        this.closing = true;
        void this.onDisconnect().finally(() => this.retryLater());
      });
      port.onMessage.addListener((frame: unknown) => {
        this.backoff = 250;
        void this.receive(port, frame as BridgeFrame);
      });
      this.event({
        kind: "extension_hello", version: WIRE.version, allowed_origins: allowedOrigins,
      });
      this.closing = false;
    } catch {
      const port = this.port;
      if (port) port.disconnect();
      else this.retryLater();
    }
  }

  private retryLater(): void {
    this.closing = false;
    clearTimeout(this.retry);
    this.retry = setTimeout(() => this.start(), this.backoff);
    this.backoff = Math.min(20_000, this.backoff * 2);
  }

  private send(frame: BridgeFrame): void {
    if (!this.port) throw this.disconnected();
    this.port.postMessage(frame);
  }

  private fits(frame: BridgeFrame): boolean {
    return new TextEncoder().encode(JSON.stringify(frame)).length <= WIRE.bridge_max_frame;
  }

  private request(method: Method, params: unknown): Promise<unknown> {
    const id = ++this.serial;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new BridgeFailure({ code: "timeout" }));
      }, 5_000);
      const complete = (callback: () => void) => {
        this.pending.delete(id);
        clearTimeout(timer);
        callback();
      };
      this.pending.set(id, {
        resolve: (value) => complete(() => resolve(value)),
        reject: (error) => complete(() => reject(error)),
      });
      try {
        this.send({ type: "request", id, method, params });
      } catch (error) {
        complete(() => reject(error));
      }
    });
  }

  private async receive(port: chrome.runtime.Port, frame: BridgeFrame): Promise<void> {
    if (this.port !== port || !frame || typeof frame !== "object") return;
    if (frame.type === "response") {
      const pending = this.pending.get(frame.id);
      if (frame.ok) pending?.resolve(frame.result);
      else pending?.reject(new BridgeFailure(frame.error));
    } else if (frame.type === "request" && Number.isSafeInteger(frame.id)) {
      let reply: BridgeFrame;
      try {
        const result = await this.dispatch(frame.method, frame.params);
        reply = { type: "response", id: frame.id, ok: true, result };
        if (!this.fits(reply)) {
          throw new BridgeFailure({ code: "payload_too_large" });
        }
      } catch (error) {
        reply = {
          type: "response", id: frame.id, ok: false,
          error: error instanceof BridgeFailure ? error.fault :
            { code: "protocol", detail: "Chromium could not complete the tab operation" },
        };
      }
      if (this.port === port) this.send(reply);
    }
  }

  private disconnected(): BridgeFailure {
    return new BridgeFailure({ code: "backend_unavailable", detail: "Native Messaging host is disconnected" });
  }
}
