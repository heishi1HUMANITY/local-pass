import type { SaveMessage, SaveMode } from "../shared/save-protocol.js";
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
    return;
  }

  const info = res.data;
  if (!info.ok || !info.origin) {
    tabOriginEl.textContent = info.error ?? "Unsupported page origin.";
    tabOriginEl.classList.add("invalid");
    idnBadge.classList.add("hidden");
    fillBtn.disabled = true;
    totpBtn.disabled = true;
    return;
  }

  tabOriginEl.textContent = info.origin;
  tabOriginEl.classList.remove("invalid");
  idnBadge.classList.toggle("hidden", !info.idnWarning);
  fillBtn.disabled = !hostConnected;
  totpBtn.disabled = !hostConnected;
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
function sendSave(message: SaveMessage): Promise<BackgroundResponse<{ status?: string; expiresAt?: number }>> {
  return new Promise((resolve) => chrome.runtime.sendMessage(message, (response) => {
    if (chrome.runtime.lastError) { resolve({ ok: false, error: "Save unavailable." }); return; }
    resolve(response as BackgroundResponse<{ status?: string; expiresAt?: number }> ?? { ok: false });
  }));
}
async function updateSavePermission(): Promise<void> {
  const enabled = await chrome.permissions.contains({ permissions: ["webNavigation"] });
  saveEnable.disabled = enabled;
  saveDisable.disabled = !enabled;
  savePrepare.disabled = !enabled;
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
    } else if (state?.status === "PENDING") {
      saveWasReady = false; saveFeedback.textContent = "Waiting for phone review.";
    } else if (state?.status === "DONE") {
      saveWasReady = false; saveFeedback.textContent = "Saved after phone approval.";
    } else if (state?.status === "NOT_SAVED") {
      saveWasReady = false; saveFeedback.textContent = "Not saved. Check the password at the service.";
    } else if (state?.status === "UNKNOWN") {
      saveWasReady = false; saveFeedback.textContent = "Status unknown. Check status or the password at the service.";
    } else if (saveWasReady) {
      saveWasReady = false; saveFeedback.textContent = "Save unavailable. Prepare again.";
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
