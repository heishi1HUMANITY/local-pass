import {
  buildSanitizedPolicy,
  validatePasswordPolicy,
  type PasswordPolicy,
} from "../shared/password-generator.js";
import type { GenFillAck, SaveMessage, SaveMode, SaveViewData } from "../shared/save-protocol.js";
import type {
  ActiveTabOriginInfo,
  BackgroundRequest,
  BackgroundResponse,
  DeviceInfo,
  ExtensionPreferences,
  FillAction,
  RemoveDeviceData,
  StartPairData,
  StatusData,
  WaitPairData,
} from "../shared/protocol.js";
import { clearTimer, startUiInterval, type TimerHandle } from "../shared/timers.js";

function sendBg<T>(req: BackgroundRequest): Promise<BackgroundResponse<T>> {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(req, (res) => {
      if (chrome.runtime.lastError) {
        resolve({
          ok: false,
          error: chrome.runtime.lastError.message ?? "Extension error",
        });
        return;
      }
      resolve(
        (res as BackgroundResponse<T>) ?? {
          ok: false,
          error: "Empty background response",
        }
      );
    });
  });
}

function normalizeEpochMs(ts: number): number {
  return ts < 1_000_000_000_000 ? ts * 1000 : ts;
}

function formatCountdown(remainingMs: number): string {
  const totalSecs = Math.max(0, Math.ceil(remainingMs / 1000));
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function formatTimestamp(ts: number): string {
  if (!ts) return "unknown";
  const d = new Date(normalizeEpochMs(ts));
  return Number.isNaN(d.getTime()) ? "unknown" : d.toLocaleDateString();
}

const hostBadge = document.getElementById("host-badge") as HTMLSpanElement;
const pcMeta = document.getElementById("pc-meta") as HTMLParagraphElement;
const tabOriginEl = document.getElementById("tab-origin") as HTMLDivElement;
const idnBadge = document.getElementById("idn-badge") as HTMLSpanElement;
const fillPhonePicker = document.getElementById("fill-phone-picker") as HTMLLabelElement;
const fillPhoneId = document.getElementById("fill-phone-id") as HTMLSelectElement;
const fillBtn = document.getElementById("fill-btn") as HTMLButtonElement;
const totpBtn = document.getElementById("totp-btn") as HTMLButtonElement;
const fillStatusEl = document.getElementById("fill-status") as HTMLParagraphElement;
const devLocalhostToggle = document.getElementById(
  "dev-localhost-toggle"
) as HTMLInputElement;
const pairBtn = document.getElementById("pair-btn") as HTMLButtonElement;
const pairPanel = document.getElementById("pair-panel") as HTMLDivElement;
const pairTimerEl = document.getElementById("pair-timer") as HTMLSpanElement;
const pairQrImg = document.getElementById("pair-qr-img") as HTMLImageElement;
const pairSasEl = document.getElementById("pair-sas") as HTMLElement;
const pairAddrEl = document.getElementById("pair-addr") as HTMLSpanElement;
const cancelPairBtn = document.getElementById(
  "cancel-pair-btn"
) as HTMLButtonElement;
const devicesListEl = document.getElementById("devices-list") as HTMLUListElement;

let activeQrBlobUrl: string | null = null;
let pairCountdownTimer: TimerHandle | null = null;
let pairPollTimer: TimerHandle | null = null;
let activePairSession: string | null = null;
let submittedDecision = false;
let pollingPair = false;
const confirmPairBtn = document.getElementById("confirm-pair-btn") as HTMLButtonElement;
const rejectPairBtn = document.getElementById("reject-pair-btn") as HTMLButtonElement;
let hostConnected = false;

function setFeedback(text: string | null, kind: "ok" | "err" = "ok"): void {
  if (!text) {
    fillStatusEl.classList.add("hidden");
    fillStatusEl.textContent = "";
    return;
  }
  fillStatusEl.textContent = text;
  fillStatusEl.className = `feedback ${kind}`;
}

function clearQrBlobUrl(): void {
  if (activeQrBlobUrl) {
    URL.revokeObjectURL(activeQrBlobUrl);
    activeQrBlobUrl = null;
  }
  pairQrImg.removeAttribute("src");
}

function stopPairingUi(): void {
  pairCountdownTimer = clearTimer(pairCountdownTimer);
  pairPollTimer = clearTimer(pairPollTimer);
  clearQrBlobUrl();
  pairPanel.classList.add("hidden");
  confirmPairBtn.classList.add("hidden");
  rejectPairBtn.classList.add("hidden");
  activePairSession = null;
  submittedDecision = false;
  pairBtn.disabled = !hostConnected;
}

function renderDevices(devices: DeviceInfo[]): void {
  const selected = fillPhoneId.value;
  const savePhone = document.getElementById("save-phone-id") as HTMLSelectElement;
  const saveSelected = savePhone.value;
  savePhone.replaceChildren(new Option("Choose a phone", ""));
  for (const device of devices) savePhone.add(new Option(device.phone_name, device.phone_id));
  savePhone.value = devices.some((device) => device.phone_id === saveSelected) ? saveSelected : "";
  const genPhone = document.getElementById("gen-phone-id") as HTMLSelectElement;
  const genSelected = genPhone.value;
  genPhone.replaceChildren(new Option("Choose a phone", ""));
  for (const device of devices) genPhone.add(new Option(device.phone_name, device.phone_id));
  genPhone.value = devices.some((device) => device.phone_id === genSelected) ? genSelected : "";
  fillPhoneId.replaceChildren(new Option("Most recent phone", ""));
  for (const device of devices) {
    fillPhoneId.add(new Option(device.phone_name, device.phone_id));
  }
  fillPhoneId.value = devices.some((device) => device.phone_id === selected) ? selected : "";
  fillPhonePicker.classList.toggle("hidden", devices.length < 2);
  devicesListEl.textContent = "";

  if (devices.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state";
    empty.textContent = "No paired phones yet.";
    devicesListEl.appendChild(empty);
    return;
  }

  for (const device of devices) {
    const item = document.createElement("li");
    item.className = "device-item";

    const info = document.createElement("div");
    info.className = "device-info";

    const name = document.createElement("span");
    name.className = "device-name";
    name.textContent = device.phone_name || "Unnamed Phone";

    const meta = document.createElement("span");
    meta.className = "device-meta";
    const endpoint = device.last_endpoint ?? "mDNS discovery";
    meta.textContent = `${device.phone_id.slice(0, 8)}... • ${endpoint} • ${formatTimestamp(device.paired_at)}`;
    meta.title = `${device.phone_id} (${endpoint})`;

    info.appendChild(name);
    info.appendChild(meta);

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn btn-danger btn-sm";
    removeBtn.textContent = "Remove";
    removeBtn.addEventListener("click", async () => {
      removeBtn.disabled = true;
      const res = await sendBg<RemoveDeviceData>({
        type: "LOCALPASS_REMOVE_DEVICE",
        phoneId: device.phone_id,
      });
      if (!res.ok) {
        setFeedback(res.error ?? "Failed to remove device.", "err");
        removeBtn.disabled = false;
        return;
      }
      await refreshHostStatus();
    });

    item.appendChild(info);
    item.appendChild(removeBtn);
    devicesListEl.appendChild(item);
  }
}

async function refreshActiveTab(): Promise<void> {
  const res = await sendBg<ActiveTabOriginInfo>({
    type: "LOCALPASS_GET_ACTIVE_TAB_INFO",
  });

  if (!res.ok || !res.data) {
    tabOriginEl.textContent = res.error ?? "Unable to inspect active tab.";
    tabOriginEl.classList.add("invalid");
    idnBadge.classList.add("hidden");
    fillBtn.disabled = true;
    totpBtn.disabled = true;
    updateGenOrigin(null, false, res.error ?? "Unable to inspect active tab.");
    return;
  }

  const info = res.data;
  if (!info.ok || !info.origin) {
    tabOriginEl.textContent = info.error ?? "Unsupported page origin.";
    tabOriginEl.classList.add("invalid");
    idnBadge.classList.add("hidden");
    fillBtn.disabled = true;
    totpBtn.disabled = true;
    updateGenOrigin(null, false, info.error ?? "Unsupported page origin.");
    return;
  }

  tabOriginEl.textContent = info.origin;
  tabOriginEl.classList.remove("invalid");
  idnBadge.classList.toggle("hidden", !info.idnWarning);
  fillBtn.disabled = !hostConnected;
  totpBtn.disabled = !hostConnected;
  const httpsOrigin = info.origin.startsWith("https://") ? info.origin : null;
  updateGenOrigin(httpsOrigin, Boolean(info.idnWarning), httpsOrigin ? null : "HTTPS page required for generation.");
}

async function refreshHostStatus(): Promise<void> {
  const res = await sendBg<StatusData>({ type: "LOCALPASS_GET_STATUS" });
  if (!res.ok || !res.data) {
    hostConnected = false;
    hostBadge.textContent = "Disconnected";
    hostBadge.className = "badge badge-err";
    pcMeta.textContent = res.error ?? "Native host com.localpass.helper unreachable";
    pairBtn.disabled = true;
    fillBtn.disabled = true;
    totpBtn.disabled = true;
    renderDevices([]);
    return;
  }

  hostConnected = true;
  hostBadge.textContent = "Connected";
  hostBadge.className = "badge badge-ok";
  pcMeta.textContent = `${res.data.pc_name} (${res.data.pc_id.slice(0, 8)}...)`;
  pairBtn.disabled = !pairPanel.classList.contains("hidden");
  renderDevices(res.data.devices ?? []);
  await refreshActiveTab();
}

function showPairing(sessionId: string, expiresAt: number, listenAddr?: string): void {
  activePairSession = sessionId;
  pairPanel.classList.remove("hidden");
  pairBtn.disabled = true;
  pairAddrEl.textContent = listenAddr ?? "";
  const deadline = normalizeEpochMs(expiresAt);
  const updateTimer = () => {
    pairTimerEl.textContent = formatCountdown(deadline - Date.now());
    if (Date.now() >= deadline && activePairSession) {
      stopPairingUi();
      setFeedback("Pairing expired.", "err");
    }
  };
  pairCountdownTimer = clearTimer(pairCountdownTimer);
  pairCountdownTimer = startUiInterval(updateTimer, 500);
  updateTimer();
  if (!pairPollTimer && activePairSession) {
    pairPollTimer = startUiInterval(() => void pollPairing(), 750);
  }
}

async function pollPairing(): Promise<void> {
  if (pollingPair) return;
  pollingPair = true;
  try {
    const result = await sendBg<WaitPairData>({ type: "LOCALPASS_GET_PAIR_STATUS" });
    const status = result.data;
    if (!result.ok || !status) return;
    if (status.stage === "none") {
      if (activePairSession) stopPairingUi();
      return;
    }
    if (activePairSession && status.session_id !== activePairSession) return;
    if (status.stage === "paired" || status.stage === "rejected") {
      if (activePairSession) {
        stopPairingUi();
        setFeedback(status.paired ? `Paired with ${status.phone_name ?? "phone"}.` : "Pairing rejected or expired.",
          status.paired ? "ok" : "err");
        await refreshHostStatus();
      }
      return;
    }
    if (!status.session_id || !status.expires_at) return;
    if (!activePairSession) showPairing(status.session_id, status.expires_at, status.listen_addr);
    const awaiting = status.stage === "awaiting_sas";
    if (awaiting) clearQrBlobUrl();
    pairSasEl.textContent = status.sas ?? "Waiting for phone";
    confirmPairBtn.classList.toggle("hidden", !awaiting);
    rejectPairBtn.classList.toggle("hidden", !awaiting);
    submittedDecision ||= typeof status.pc_confirmed === "boolean";
    confirmPairBtn.disabled = submittedDecision;
    rejectPairBtn.disabled = submittedDecision;
  } finally {
    pollingPair = false;
  }
}

async function startPairingFlow(): Promise<void> {
  stopPairingUi();
  setFeedback(null);
  pairBtn.disabled = true;
  const result = await sendBg<StartPairData>({ type: "LOCALPASS_START_PAIR" });
  if (!result.ok || !result.data) {
    setFeedback(result.error ?? "Failed to start pairing.", "err");
    pairBtn.disabled = !hostConnected;
    await pollPairing();
    return;
  }
  const data = result.data;
  activeQrBlobUrl = URL.createObjectURL(new Blob([data.qr_svg], { type: "image/svg+xml" }));
  pairQrImg.src = activeQrBlobUrl;
  pairSasEl.textContent = "Waiting for phone";
  showPairing(data.session_id, data.expires_at, data.listen_addr);
}

async function submitPairDecision(confirmed: boolean): Promise<void> {
  if (!activePairSession || submittedDecision) return;
  submittedDecision = true;
  confirmPairBtn.disabled = true;
  rejectPairBtn.disabled = true;
  const result = await sendBg({
    type: "LOCALPASS_CONFIRM_PAIR", sessionId: activePairSession, confirmed,
  });
  if (!result.ok) {
    submittedDecision = false;
    setFeedback(result.error ?? "Failed to submit pairing confirmation.", "err");
  }
  await pollPairing();
}

confirmPairBtn.addEventListener("click", () => void submitPairDecision(true));
rejectPairBtn.addEventListener("click", () => void submitPairDecision(false));

async function requestFill(action: FillAction): Promise<void> {
  fillBtn.disabled = true;
  totpBtn.disabled = true;
  setFeedback("Requesting approval on phone...", "ok");

  const res = await sendBg<{ filledFields: number; origin: string }>({
    type: "LOCALPASS_FILL_ACTIVE_TAB",
    action,
    ...(fillPhoneId.value ? { phoneId: fillPhoneId.value } : {}),
  });

  if (!res.ok) {
    setFeedback(res.error ?? "Fill failed.", "err");
  } else {
    setFeedback(
      `Filled ${res.data?.filledFields ?? 1} field(s) for ${res.data?.origin ?? "tab"}.`,
      "ok"
    );
  }
  await refreshActiveTab();
}

fillBtn.addEventListener("click", () => void requestFill("login"));
totpBtn.addEventListener("click", () => void requestFill("totp"));

devLocalhostToggle.addEventListener("change", async () => {
  const response = await sendBg<ExtensionPreferences>({
    type: "LOCALPASS_SET_PREFERENCES",
    allowDevLocalhost: devLocalhostToggle.checked,
  });
  devLocalhostToggle.checked = response.data?.allowDevLocalhost === true;
  if (!response.ok) setFeedback(response.error ?? "Could not update developer settings.", "err");
  await refreshActiveTab();
});

pairBtn.addEventListener("click", () => {
  void startPairingFlow();
});

cancelPairBtn.addEventListener("click", () => {
  stopPairingUi();
});

window.addEventListener("unload", () => {
  clearQrBlobUrl();
  saveViewTimer = clearTimer(saveViewTimer);
});

const saveEnable = document.getElementById("save-enable") as HTMLButtonElement;
const saveDisable = document.getElementById("save-disable") as HTMLButtonElement;
const savePrepare = document.getElementById("save-prepare") as HTMLButtonElement;
const saveCancel = document.getElementById("save-cancel") as HTMLButtonElement;
const saveStatus = document.getElementById("save-status-btn") as HTMLButtonElement;
const saveDismiss = document.getElementById("save-dismiss") as HTMLButtonElement;
const savePhone = document.getElementById("save-phone-id") as HTMLSelectElement;
const saveMode = document.getElementById("save-mode") as HTMLSelectElement;
const saveAccount = document.getElementById("save-account") as HTMLInputElement;
const saveAccountLabel = document.getElementById("save-account-label") as HTMLLabelElement;
const saveFeedback = document.getElementById("save-feedback") as HTMLParagraphElement;
let saveViewTimer: TimerHandle | null = null;
let saveViewPolling = false;
let saveWasReady = false;
let webNavPermission = false;

const genOriginEl = document.getElementById("gen-origin") as HTMLDivElement;
const genIdnBadge = document.getElementById("gen-idn-badge") as HTMLSpanElement;
const genPhone = document.getElementById("gen-phone-id") as HTMLSelectElement;
const genMode = document.getElementById("gen-mode") as HTMLSelectElement;
const genAccount = document.getElementById("gen-account") as HTMLInputElement;
const genLength = document.getElementById("gen-length") as HTMLInputElement;
const genExcluded = document.getElementById("gen-excluded") as HTMLInputElement;
const genUpperEn = document.getElementById("gen-upper-en") as HTMLInputElement;
const genUpperReq = document.getElementById("gen-upper-req") as HTMLInputElement;
const genLowerEn = document.getElementById("gen-lower-en") as HTMLInputElement;
const genLowerReq = document.getElementById("gen-lower-req") as HTMLInputElement;
const genDigitsEn = document.getElementById("gen-digits-en") as HTMLInputElement;
const genDigitsReq = document.getElementById("gen-digits-req") as HTMLInputElement;
const genPunctEn = document.getElementById("gen-punct-en") as HTMLInputElement;
const genPunctReq = document.getElementById("gen-punct-req") as HTMLInputElement;
const genPolicySummary = document.getElementById("gen-policy-summary") as HTMLParagraphElement;
const genAlphabetEl = document.getElementById("gen-alphabet") as HTMLDivElement;
const genPolicyError = document.getElementById("gen-policy-error") as HTMLParagraphElement;
const genConfirmRules = document.getElementById("gen-confirm-rules") as HTMLInputElement;
const genConfirmRecovery = document.getElementById("gen-confirm-recovery") as HTMLInputElement;
const genFillBtn = document.getElementById("gen-fill-btn") as HTMLButtonElement;
const genCancelBtn = document.getElementById("gen-cancel-btn") as HTMLButtonElement;
const genStatusBtn = document.getElementById("gen-status-btn") as HTMLButtonElement;
const genDismissBtn = document.getElementById("gen-dismiss-btn") as HTMLButtonElement;
const genFeedback = document.getElementById("gen-feedback") as HTMLParagraphElement;

let genOriginHttps: string | null = null;
let genBusy = false;

function setGenFeedback(text: string | null, kind: "ok" | "err" = "ok"): void {
  if (!text) {
    genFeedback.classList.add("hidden");
    genFeedback.textContent = "";
    return;
  }
  genFeedback.textContent = text;
  genFeedback.className = `feedback ${kind}`;
}

function readUiPolicy(): PasswordPolicy {
  const parsedLen = Number.parseInt(genLength.value, 10);
  return buildSanitizedPolicy({
    length: Number.isFinite(parsedLen) ? parsedLen : 0,
    classes: {
      uppercase: { enabled: genUpperEn.checked, required: genUpperReq.checked },
      lowercase: { enabled: genLowerEn.checked, required: genLowerReq.checked },
      digits: { enabled: genDigitsEn.checked, required: genDigitsReq.checked },
      punctuation: { enabled: genPunctEn.checked, required: genPunctReq.checked },
    },
    excludedInput: genExcluded.value,
  });
}

function syncClassTogglePairs(): void {
  const pairs: Array<[HTMLInputElement, HTMLInputElement]> = [
    [genUpperEn, genUpperReq],
    [genLowerEn, genLowerReq],
    [genDigitsEn, genDigitsReq],
    [genPunctEn, genPunctReq],
  ];
  for (const [en, req] of pairs) {
    if (!en.checked) {
      req.checked = false;
      req.disabled = true;
    } else {
      req.disabled = false;
    }
  }
}

function updateGenPolicyUi(): boolean {
  syncClassTogglePairs();
  const policy = readUiPolicy();
  const res = validatePasswordPolicy(policy);
  const reqText = res.requiredClasses.length > 0 ? res.requiredClasses.join(", ") : "none";
  genPolicySummary.textContent =
    `Alphabet: ${res.alphabet.length} chars | Required: ${reqText} | Length: ${policy.length || "?"} | Strength: ${res.bitStrength} bits`;
  genAlphabetEl.textContent = res.alphabet.length > 0 ? res.alphabet.join("") : "(empty alphabet)";
  if (!res.ok) {
    genPolicyError.textContent = res.error;
    genPolicyError.classList.remove("hidden");
  } else {
    genPolicyError.textContent = "";
    genPolicyError.classList.add("hidden");
  }
  return res.ok;
}

function updateGenButtonState(): void {
  const policyValid = updateGenPolicyUi();
  const canSubmit = webNavPermission &&
    genOriginHttps !== null &&
    genPhone.value.length > 0 &&
    genAccount.value.length > 0 &&
    genConfirmRules.checked &&
    genConfirmRecovery.checked &&
    policyValid &&
    !genBusy;
  genFillBtn.disabled = !canSubmit;
}

function updateGenOrigin(httpsOrigin: string | null, idnWarning: boolean, errorText: string | null): void {
  genOriginHttps = httpsOrigin;
  if (httpsOrigin) {
    genOriginEl.textContent = httpsOrigin;
    genOriginEl.classList.remove("invalid");
    genIdnBadge.classList.toggle("hidden", !idnWarning);
  } else {
    genOriginEl.textContent = errorText ?? "HTTPS page required for generation.";
    genOriginEl.classList.add("invalid");
    genIdnBadge.classList.add("hidden");
  }
  updateGenButtonState();
}

function sendSave(message: SaveMessage): Promise<BackgroundResponse<SaveViewData> & Partial<GenFillAck>> {
  return new Promise((resolve) => chrome.runtime.sendMessage(message, (response) => {
    if (chrome.runtime.lastError) { resolve({ ok: false, error: "Save unavailable." }); return; }
    resolve((response as BackgroundResponse<SaveViewData> & Partial<GenFillAck>) ?? { ok: false });
  }));
}
async function updateSavePermission(): Promise<void> {
  const enabled = await chrome.permissions.contains({ permissions: ["webNavigation"] });
  webNavPermission = enabled;
  saveEnable.disabled = enabled;
  saveDisable.disabled = !enabled;
  savePrepare.disabled = !enabled;
  if (!enabled && !genFeedback.textContent) {
    setGenFeedback("Enable save permission above before generating.", "err");
  } else if (enabled && genFeedback.textContent === "Enable save permission above before generating.") {
    setGenFeedback(null);
  }
  updateGenButtonState();
}
function formatGenStatusText(status: string, expiresAt?: number): { text: string; kind: "ok" | "err" } | null {
  if (status === "FILLED" && expiresAt) {
    return { text: `Filled. Submit on the page (${formatCountdown(expiresAt - Date.now())}).`, kind: "ok" };
  }
  if (status === "PARTIALLY_FILLED") {
    return { text: "Partially filled. Clear password fields on the page before retrying.", kind: "err" };
  }
  if (status === "PENDING") return { text: "Pending phone review.", kind: "ok" };
  if (status === "DONE") return { text: "Saved.", kind: "ok" };
  if (status === "NOT_SAVED") {
    return {
      text: "Not saved. Keep any authenticated session open, check phone review, and use the service's authenticated password change or account-recovery flow.",
      kind: "err",
    };
  }
  if (status === "UNKNOWN") {
    return {
      text: "Save status unknown. Check status/phone review, and keep any authenticated session open to use the service's authenticated change or account-recovery flow.",
      kind: "err",
    };
  }
  return null;
}
async function updateSaveView(): Promise<void> {
  if (saveViewPolling) return;
  saveViewPolling = true;
  try {
    const result = await sendSave({ type: "LOCALPASS_SAVE_VIEW" });
    const state = result.data;
    if (state?.status === "READY" && state.expiresAt) {
      saveWasReady = true;
      saveFeedback.textContent = `Ready for one submission: ${formatCountdown(state.expiresAt - Date.now())}`;
    } else if (state?.status === "FILLED" && state.expiresAt) {
      saveWasReady = true;
      saveFeedback.textContent = `Filled. Submit on the page (${formatCountdown(state.expiresAt - Date.now())}).`;
    } else if (state?.status === "PARTIALLY_FILLED") {
      saveWasReady = false;
      saveFeedback.textContent = "Partially filled. Clear password fields on the page before retrying.";
    } else if (state?.status === "PENDING") {
      saveWasReady = false; saveFeedback.textContent = "Pending phone review.";
    } else if (state?.status === "DONE") {
      saveWasReady = false; saveFeedback.textContent = "Saved.";
    } else if (state?.status === "NOT_SAVED") {
      saveWasReady = false; saveFeedback.textContent = "Not saved. Check the password at the service.";
    } else if (state?.status === "UNKNOWN") {
      saveWasReady = false; saveFeedback.textContent = "Save status unknown. Check status or the password at the service.";
    } else if (saveWasReady) {
      saveWasReady = false; saveFeedback.textContent = "Save unavailable. Prepare again.";
    }
    const genMsg = state ? formatGenStatusText(state.status, state.expiresAt) : null;
    if (genMsg) {
      setGenFeedback(genMsg.text, genMsg.kind);
    }
  } finally { saveViewPolling = false; }
}
chrome.runtime.onMessage.addListener((message) => {
  if (message && typeof message === "object" && (message as { type?: unknown }).type === "LOCALPASS_SAVE_EVENT") {
    void updateSaveView();
  }
});
saveMode.addEventListener("change", () => saveAccountLabel.classList.toggle("hidden", saveMode.value !== "replace"));
saveEnable.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void chrome.permissions.request({ permissions: ["webNavigation"] }).then(async (granted) => {
    saveFeedback.textContent = granted ? "Save enabled. Prepare the next submission." : "Save permission was not granted.";
    await updateSavePermission();
  });
});
saveDisable.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    await sendSave({ type: "LOCALPASS_SAVE_CANCEL" });
    await chrome.permissions.remove({ permissions: ["webNavigation"] });
    saveFeedback.textContent = "Save disabled.";
    await updateSavePermission();
  })();
});
savePrepare.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    savePrepare.disabled = true;
    const mode = saveMode.value as SaveMode;
    const result = await sendSave({ type: "LOCALPASS_SAVE_PREPARE", phoneId: savePhone.value, mode,
      account: mode === "replace" ? saveAccount.value : "" });
    if (!result.ok || !result.data?.expiresAt) {
      saveFeedback.textContent = result.error ?? "Could not prepare save.";
      await updateSavePermission(); return;
    }
    await updateSaveView();
  })();
});
saveCancel.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_CANCEL" }).then(() => {
    saveFeedback.textContent = "Cancellation requested. Check status."; void updateSavePermission();
  });
});
saveStatus.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_STATUS" }).then((result) => {
    const status = result.data?.status ?? "UNKNOWN";
    saveFeedback.textContent = status === "DONE" ? "Saved after phone approval." :
      status === "PENDING" ? "Waiting for phone review." : status === "NOT_SAVED" ? "Not saved. Check the password at the service." :
      status === "READY" ? "Ready for one submission." : "Status unknown. Check the password at the service.";
  });
});
saveDismiss.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_DISMISS" }).then((result) => {
    saveFeedback.textContent = result.ok ? "Result dismissed." : "Save is still active.";
    void updateSavePermission();
  });
});

for (const el of [
  genPhone, genMode, genAccount, genLength, genExcluded,
  genUpperEn, genUpperReq, genLowerEn, genLowerReq,
  genDigitsEn, genDigitsReq, genPunctEn, genPunctReq,
  genConfirmRules, genConfirmRecovery,
]) {
  el.addEventListener("input", updateGenButtonState);
  el.addEventListener("change", updateGenButtonState);
}

genFillBtn.addEventListener("click", (event) => {
  if (!event.isTrusted || genBusy) return;
  void (async () => {
    genBusy = true;
    updateGenButtonState();
    try {
      const policy = readUiPolicy();
      const mode = genMode.value as SaveMode;
      const result = await sendSave({
        type: "LOCALPASS_GEN_PREPARE_AND_FILL",
        phoneId: genPhone.value,
        mode,
        account: genAccount.value,
        policy,
        targetModeConfirmed: genConfirmRules.checked,
        recoveryConfirmed: genConfirmRecovery.checked,
      });
      if (!result.ok) {
        if (result.partiallyFilled || result.errorCode === "PARTIALLY_FILLED") {
          setGenFeedback("Partially filled. Clear password fields on the page before retrying.", "err");
        } else if (result.errorCode === "MAX_LENGTH_EXCEEDED" && typeof result.maxLength === "number") {
          setGenFeedback(
            `Site maxLength (${result.maxLength}) is shorter than policy length (${policy.length}). LocalPass never truncates or lowers the 128-bit floor.`,
            "err"
          );
        } else {
          setGenFeedback(result.error ?? "Could not generate and fill password.", "err");
        }
        return;
      }
      await updateSaveView();
    } finally {
      genBusy = false;
      updateGenButtonState();
    }
  })();
});

genCancelBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_CANCEL" }).then(() => {
    setGenFeedback("Cancellation requested. Check status.", "ok");
    void updateSavePermission();
  });
});

genStatusBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_STATUS" }).then((result) => {
    const status = result.data?.status ?? "UNKNOWN";
    const msg = formatGenStatusText(status, result.data?.expiresAt);
    setGenFeedback(msg?.text ?? "Save status unknown. Check status or the password at the service.", msg?.kind ?? "err");
  });
});

genDismissBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_DISMISS" }).then((result) => {
    setGenFeedback(result.ok ? null : "Save is still active.", result.ok ? "ok" : "err");
    void updateSavePermission();
  });
});

async function init(): Promise<void> {
  await updateSavePermission();
  await updateSaveView();
  saveViewTimer = startUiInterval(() => void updateSaveView(), 500);
  const prefRes = await sendBg<ExtensionPreferences>({
    type: "LOCALPASS_GET_PREFERENCES",
  });
  if (prefRes.ok && prefRes.data) {
    devLocalhostToggle.checked = prefRes.data.allowDevLocalhost;
  }
  await refreshHostStatus();
  await refreshActiveTab();
  await pollPairing();
}

void init();
