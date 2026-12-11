export const LOCALHOST_SCRIPT_ID = "localpass-localhost";
export const LOCALHOST_REGISTRATION: chrome.scripting.RegisteredContentScript = {
  id: LOCALHOST_SCRIPT_ID,
  matches: ["http://localhost/*", "http://127.0.0.1/*"],
  js: ["content.js"],
  allFrames: true,
  runAt: "document_idle",
  persistAcrossSessions: false,
};

export interface LocalhostRegistrationDeps {
  status(): Promise<boolean>;
  setEnabled(enabled: boolean): Promise<boolean>;
  registered(): Promise<boolean>;
  register(): Promise<void>;
  unregister(): Promise<void>;
  cancel(): void;
  notify(kind: "suspend" | "recheck"): void;
}

export class LocalhostRegistrationController {
  private queue: Promise<void> = Promise.resolve();
  private epoch = 0;
  private admissionAllowed = false;
  private suspended = false;
  constructor(private readonly deps: LocalhostRegistrationDeps) {}

  private enqueue<T>(job: () => Promise<T>): Promise<T> {
    const next = this.queue.then(job);
    this.queue = next.then(() => undefined, () => undefined);
    return next;
  }

  private deny(notify = true, cancel = true): void {
    this.admissionAllowed = false;
    if (cancel) this.deps.cancel();
    if (notify && !this.suspended) this.deps.notify("suspend");
    if (notify) this.suspended = true;
  }

  private async sweep(): Promise<void> {
    try { await this.deps.unregister(); } catch { /* Best effort after policy denial. */ }
  }

  private async reconcile(sweepFirst: boolean, knownStatus?: boolean, skipCancel = false): Promise<boolean> {
    if (sweepFirst) await this.sweep();
    let enabled: boolean;
    try { enabled = knownStatus ?? await this.deps.status(); }
    catch { this.deny(true, !skipCancel); await this.sweep(); return false; }
    const wasAllowed = this.admissionAllowed;
    if (!enabled) this.deny(false, !skipCancel);
    try {
      const registered = await this.deps.registered();
      if (enabled && !registered) await this.deps.register();
      if (!enabled) {
        if (wasAllowed || registered) this.deny(true, false);
        else this.suspended = true;
        if (registered) await this.deps.unregister();
      }
      return enabled;
    } catch {
      this.deny(true, !skipCancel);
      await this.sweep();
      return false;
    }
  }

  public isAdmissionAllowed(): boolean { return this.admissionAllowed; }

  public currentEpoch(): number { return this.epoch; }

  public reconcileLocalhostRegistration(cause: "wake" | "status" | "admission" | "installed", knownStatus?: boolean, skipCancel = false, expectedEpoch = this.epoch): Promise<boolean> {
    const epoch = expectedEpoch;
    return this.enqueue(async () => {
      if (epoch !== this.epoch) return false;
      const enabled = await this.reconcile(cause === "installed", knownStatus, skipCancel);
      this.admissionAllowed = enabled && epoch === this.epoch;
      if (this.admissionAllowed) this.suspended = false;
      return this.admissionAllowed;
    });
  }

  public setEnabled(enabled: boolean): Promise<boolean> {
    const epoch = ++this.epoch;
    if (!enabled) this.deny();
    return this.enqueue(async () => {
      if (epoch !== this.epoch) return false;
      try {
        if (!await this.deps.setEnabled(enabled) && enabled) throw new Error("Localhost preference was rejected.");
        if (!enabled) { await this.sweep(); return true; }
        if (epoch !== this.epoch || !await this.reconcile(false)) throw new Error("Localhost registration failed.");
        if (epoch !== this.epoch) throw new Error("Localhost preference changed.");
        this.admissionAllowed = true;
        this.suspended = false;
        this.deps.notify("recheck");
        return true;
      } catch {
        this.deny();
        try { await this.deps.setEnabled(false); } catch { /* Admission still requires fresh status. */ }
        await this.sweep();
        return false;
      }
    });
  }
}
