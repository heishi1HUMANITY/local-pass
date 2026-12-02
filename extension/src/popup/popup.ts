import type {
  ActiveTabOriginInfo,
  BackgroundRequest,
  BackgroundResponse,
  DeviceInfo,
  ExtensionPreferences,
  FillAction,
  ListDevicesData,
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
let knownDeviceIds = new Set<string>();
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
  pairBtn.disabled = !hostConnected;
}

function renderDevices(devices: DeviceInfo[]): void {
  knownDeviceIds = new Set(devices.map((d) => d.phone_id));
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

async function startPairingFlow(): Promise<void> {
  setFeedback(null);
  pairBtn.disabled = true;

  const res = await sendBg<StartPairData>({ type: "LOCALPASS_START_PAIR" });
  if (!res.ok || !res.data) {
    setFeedback(res.error ?? "Failed to start pairing session.", "err");
    pairBtn.disabled = !hostConnected;
    return;
  }

  const data = res.data;
  clearQrBlobUrl();
  // Render SVG inside a sandboxed image Blob URL to eliminate script execution risk.
  const svgBlob = new Blob([data.qr_svg], { type: "image/svg+xml" });
  activeQrBlobUrl = URL.createObjectURL(svgBlob);
  pairQrImg.src = activeQrBlobUrl;

  pairSasEl.textContent = "Waiting...";
  pairAddrEl.textContent = data.listen_addr ? `Listening: ${data.listen_addr}` : "";
  pairPanel.classList.remove("hidden");

  const expiresMs = normalizeEpochMs(data.expires_at);
  const updateTimer = () => {
    const remaining = expiresMs - Date.now();
    pairTimerEl.textContent = formatCountdown(remaining);
    if (remaining <= 0) {
      stopPairingUi();
      setFeedback("Pairing QR code expired.", "err");
    }
  };
  updateTimer();
  pairCountdownTimer = startUiInterval(updateTimer, 500);

  // Trigger optional wait_pair in parallel so SAS updates if pc-helper supports it.
  void sendBg<WaitPairData>({ type: "LOCALPASS_WAIT_PAIR" }).then((waitRes) => {
    if (pairPanel.classList.contains("hidden")) return;
    if (waitRes.ok && waitRes.data) {
      if (waitRes.data.sas) {
        pairSasEl.textContent = waitRes.data.sas;
      }
      if (waitRes.data.paired) {
        setFeedback(
          `Paired with ${waitRes.data.phone_name ?? "new phone"} (SAS: ${waitRes.data.sas ?? "verified"}).`,
          "ok"
        );
        stopPairingUi();
        void refreshHostStatus();
      }
    }
  });

  const baselineIds = new Set(knownDeviceIds);
  pairPollTimer = startUiInterval(async () => {
    const devRes = await sendBg<ListDevicesData>({
      type: "LOCALPASS_LIST_DEVICES",
    });
    if (!devRes.ok || !devRes.data) return;
    const added = devRes.data.devices.find(
      (d) => !baselineIds.has(d.phone_id)
    );
    if (added) {
      setFeedback(`Paired with ${added.phone_name}.`, "ok");
      stopPairingUi();
      await refreshHostStatus();
    }
  }, 1500);
}

async function requestFill(action: FillAction): Promise<void> {
  fillBtn.disabled = true;
  totpBtn.disabled = true;
  setFeedback("Requesting approval on phone...", "ok");

  const res = await sendBg<{ filledFields: number; origin: string }>({
    type: "LOCALPASS_FILL_ACTIVE_TAB",
    action,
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
  await sendBg<ExtensionPreferences>({
    type: "LOCALPASS_SET_PREFERENCES",
    allowDevLocalhost: devLocalhostToggle.checked,
  });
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
});

async function init(): Promise<void> {
  const prefRes = await sendBg<ExtensionPreferences>({
    type: "LOCALPASS_GET_PREFERENCES",
  });
  if (prefRes.ok && prefRes.data) {
    devLocalhostToggle.checked = prefRes.data.allowDevLocalhost;
  }
  await refreshHostStatus();
  await refreshActiveTab();
}

void init();
