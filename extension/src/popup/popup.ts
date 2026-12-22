import {
  buildSanitizedPolicy,
  validatePasswordPolicy,
  type PasswordPolicy,
} from "../shared/password-generator.js";
import { ensureWasmReady, isWasmReady } from "../shared/wasm-runtime.js";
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

const isJa = typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("ja");

const UI_STRINGS = isJa
  ? {
      activeOrigin: "現在のタブ Origin",
      phone: "スマホ",
      fillActiveTab: "スマホで承認して入力",
      fillTotp: "TOTP コードを入力",
      saveTitle: "パスワードを保存",
      saveDesc: "準備すると、次に送信される対象パスワードを選択したスマホへ送ります。サービス側で結果を確認したあと、スマホで承認してください。",
      enableSave: "保存を有効化",
      disableSave: "保存を無効化",
      operation: "操作",
      opCreate: "新規作成",
      opReplace: "パスワード更新",
      exactAccount: "正確なアカウント名",
      prepareNext: "次の送信を保存対象にする",
      cancel: "キャンセル",
      checkStatus: "状態を確認",
      dismissResult: "結果を閉じる",
      genTitle: "パスワード生成",
      exactAccountManual: "正確なアカウント名（手動入力）",
      policySettings: "ポリシー設定",
      genAndFill: "生成してフォームに入力",
      pairedPhones: "ペアリング済みスマホ",
      pairNewPhone: "新しいスマホをペアリング",
      scanQrMobile: "LocalPass モバイルで QR をスキャン",
      navFill: "Fill",
      navSave: "Save",
      navGenerate: "Generate",
      navDevices: "Devices",
      mostRecentPhone: "最新のスマホ",
      choosePhone: "スマホを選択",
      noPairedPhones: "ペアリング済みのスマホはありません。",
      remove: "削除",
      removeDeviceTitle: "スマホの接続を削除しますか？",
      removeDeviceDesc: "この拡張機能から選択したスマホとのペアリングを削除します。",
      genLength: "長さ (16-128)",
      genExcludeChars: "除外する文字",
      genUpper: "大文字 (A-Z)",
      genLower: "小文字 (a-z)",
      genDigits: "数字 (0-9)",
      genPunct: "記号",
      genAllow: "許可",
      genRequire: "必須",
      genConfirmRulesText: "ロック解除したスマホ上で、HTTPS Origin・正確なアカウント名・作成/更新ルール（新規は0件、更新は1件一致）を確認しました。",
      genConfirmRecoveryText: "サービスやスマホ保存に失敗した場合に備え、別のアカウント復旧手段を持っています。",
      verificationSas: "確認コード (SAS)",
      close: "閉じる",
      confirmMatch: "一致を確認",
      reject: "拒否",
      devLocalhostTitle: "Dev Localhost モード",
      devLocalhostDesc: "http://localhost と 127.0.0.1 を許可（1時間で期限切れ）",
      connected: "接続中",
      disconnected: "未接続",
      waitingForPhone: "スマホの応答待ち",
      pairingExpired: "ペアリングの有効期限が切れました。",
      pairingRejectedOrExpired: "ペアリングが拒否されたか期限切れです。",
      requestingApproval: "スマホで承認を待機中...",
      fillFailed: "入力に失敗しました。",
      saved: "保存しました。",
      pendingPhoneReview: "スマホでの承認待ちです。",
      enableSaveBeforeGen: "生成する前に Save タブで保存を有効にしてください。",
    }
  : {
      activeOrigin: "Active Tab Origin",
      phone: "Phone",
      fillActiveTab: "Fill Active Tab",
      fillTotp: "Fill TOTP",
      saveTitle: "Save a password",
      saveDesc: "Preparing permits sending the next eligible password to the selected phone. Check the result at the service, then approve on your phone.",
      enableSave: "Enable save",
      disableSave: "Disable save",
      operation: "Operation",
      opCreate: "Create login",
      opReplace: "Replace password",
      exactAccount: "Exact account",
      prepareNext: "Prepare next submission",
      cancel: "Cancel",
      checkStatus: "Check status",
      dismissResult: "Dismiss result",
      genTitle: "Generate password",
      exactAccountManual: "Exact account (manual entry)",
      policySettings: "Policy settings",
      genAndFill: "Generate and fill",
      pairedPhones: "Paired Phones",
      pairNewPhone: "Pair New Phone",
      scanQrMobile: "Scan QR with LocalPass Mobile",
      navFill: "Fill",
      navSave: "Save",
      navGenerate: "Generate",
      navDevices: "Devices",
      mostRecentPhone: "Most recent phone",
      choosePhone: "Choose a phone",
      noPairedPhones: "No paired phones yet.",
      remove: "Remove",
      removeDeviceTitle: "Remove paired phone?",
      removeDeviceDesc: "This extension will stop communicating with the selected phone.",
      genLength: "Length (16-128)",
      genExcludeChars: "Exclude chars",
      genUpper: "Uppercase (A-Z)",
      genLower: "Lowercase (a-z)",
      genDigits: "Digits (0-9)",
      genPunct: "Punctuation",
      genAllow: "Allow",
      genRequire: "Require",
      genConfirmRulesText: "I confirmed this HTTPS origin, exact account string, and Create/Replace mode rules (0 existing for Create, 1 exact match for Replace) on my unlocked phone.",
      genConfirmRecoveryText: "I have an independent account-recovery method in case the service or phone save fails.",
      verificationSas: "Verification SAS",
      close: "Close",
      confirmMatch: "Confirm Match",
      reject: "Reject",
      devLocalhostTitle: "Dev Localhost Mode",
      devLocalhostDesc: "Allow http://localhost & 127.0.0.1 (expires after 1 hour)",
      connected: "Connected",
      disconnected: "Disconnected",
      waitingForPhone: "Waiting for phone",
      pairingExpired: "Pairing expired.",
      pairingRejectedOrExpired: "Pairing rejected or expired.",
      requestingApproval: "Requesting approval on phone...",
      fillFailed: "Fill failed.",
      saved: "Saved.",
      pendingPhoneReview: "Pending phone review.",
      enableSaveBeforeGen: "Enable save permission in Save tab before generating.",
    };

function applyI18n(): void {
  for (const el of Array.from(document.querySelectorAll<HTMLElement>("[data-i18n]"))) {
    const key = el.dataset.i18n as keyof typeof UI_STRINGS | undefined;
    if (key && key in UI_STRINGS) {
      el.textContent = UI_STRINGS[key];
    }
  }
}

const hostBadge = document.getElementById("host-badge") as HTMLSpanElement;
const pcMeta = document.getElementById("pc-meta") as HTMLParagraphElement;
const tabOriginEl = document.getElementById("tab-origin") as HTMLDivElement;
const idnBadge = document.getElementById("idn-badge") as HTMLSpanElement;
const fillPhonePicker = document.getElementById("fill-phone-picker") as HTMLDivElement;
const fillPhoneBtn = document.getElementById("fill-phone-btn") as HTMLButtonElement;
const fillPhoneLabel = document.getElementById("fill-phone-label") as HTMLSpanElement;
const fillBtn = document.getElementById("fill-btn") as HTMLButtonElement;
const totpBtn = document.getElementById("totp-btn") as HTMLButtonElement;
const fillStatusEl = document.getElementById("fill-status") as HTMLParagraphElement;
const devicesFeedbackEl = document.getElementById("devices-feedback") as HTMLParagraphElement;
const devLocalhostToggle = document.getElementById("dev-localhost-toggle") as HTMLInputElement;
const pairBtn = document.getElementById("pair-btn") as HTMLButtonElement;
const pairPanel = document.getElementById("pair-panel") as HTMLDivElement;
const pairTimerEl = document.getElementById("pair-timer") as HTMLSpanElement;
const pairQrImg = document.getElementById("pair-qr-img") as HTMLImageElement;
const pairSasEl = document.getElementById("pair-sas") as HTMLElement;
const pairAddrEl = document.getElementById("pair-addr") as HTMLSpanElement;
const cancelPairBtn = document.getElementById("cancel-pair-btn") as HTMLButtonElement;
const devicesListEl = document.getElementById("devices-list") as HTMLUListElement;
const confirmPairBtn = document.getElementById("confirm-pair-btn") as HTMLButtonElement;
const rejectPairBtn = document.getElementById("reject-pair-btn") as HTMLButtonElement;

const savePhoneBtn = document.getElementById("save-phone-btn") as HTMLButtonElement;
const savePhoneLabel = document.getElementById("save-phone-label") as HTMLSpanElement;
const saveModeCreate = document.getElementById("save-mode-create") as HTMLButtonElement;
const saveModeReplace = document.getElementById("save-mode-replace") as HTMLButtonElement;
const genPhoneBtn = document.getElementById("gen-phone-btn") as HTMLButtonElement;
const genPhoneLabel = document.getElementById("gen-phone-label") as HTMLSpanElement;
const genModeCreate = document.getElementById("gen-mode-create") as HTMLButtonElement;
const genModeReplace = document.getElementById("gen-mode-replace") as HTMLButtonElement;
const genPolicyToggle = document.getElementById("gen-policy-toggle") as HTMLButtonElement;
const genPolicyChevron = document.getElementById("gen-policy-chevron") as HTMLSpanElement;
const genPolicyDrawer = document.getElementById("gen-policy-drawer") as HTMLDivElement;

const pickerModal = document.getElementById("picker-modal") as HTMLDivElement;
const pickerTitle = document.getElementById("picker-title") as HTMLHeadingElement;
const pickerOptionsEl = document.getElementById("picker-options") as HTMLDivElement;
const pickerCancel = document.getElementById("picker-cancel") as HTMLButtonElement;
const pickerCloseX = document.getElementById("picker-close-x") as HTMLButtonElement;

const confirmModal = document.getElementById("confirm-modal") as HTMLDivElement;
const confirmTitle = document.getElementById("confirm-title") as HTMLHeadingElement;
const confirmDesc = document.getElementById("confirm-desc") as HTMLParagraphElement;
const confirmTarget = document.getElementById("confirm-target") as HTMLDivElement;
const confirmCancel = document.getElementById("confirm-cancel") as HTMLButtonElement;
const confirmOk = document.getElementById("confirm-ok") as HTMLButtonElement;

let activeQrBlobUrl: string | null = null;
let pairCountdownTimer: TimerHandle | null = null;
let pairPollTimer: TimerHandle | null = null;
let activePairSession: string | null = null;
let submittedDecision = false;
let pollingPair = false;
let hostConnected = false;

let knownDevices: DeviceInfo[] = [];
let selectedFillPhoneId = "";
let selectedSavePhoneId = "";
let selectedGenPhoneId = "";
let selectedSaveMode: SaveMode = "create";
let selectedGenMode: SaveMode = "create";
let pendingConfirmAction: (() => Promise<void>) | null = null;

function setActiveTab(tab: "fill" | "save" | "generate" | "devices"): void {
  const panes: Record<string, HTMLElement | null> = {
    fill: document.getElementById("tab-fill"),
    save: document.getElementById("tab-save"),
    generate: document.getElementById("tab-generate"),
    devices: document.getElementById("tab-devices"),
  };
  for (const [key, pane] of Object.entries(panes)) {
    if (pane) pane.classList.toggle("hidden", key !== tab);
  }
  for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>(".nav-btn"))) {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
}

for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>(".nav-btn"))) {
  btn.addEventListener("click", () => {
    const t = btn.dataset.tab as "fill" | "save" | "generate" | "devices" | undefined;
    if (t) setActiveTab(t);
  });
}

function openPickerModal(
  title: string,
  options: Array<{ value: string; label: string }>,
  currentValue: string,
  onSelect: (val: string) => void
): void {
  pickerTitle.textContent = title;
  pickerCancel.textContent = UI_STRINGS.cancel;
  pickerOptionsEl.replaceChildren();
  for (const opt of options) {
    const btn = document.createElement("button");
    btn.type = "button";
    const active = opt.value === currentValue;
    btn.className = active ? "modal-option-btn active" : "modal-option-btn";

    const labelSpan = document.createElement("span");
    labelSpan.textContent = opt.label;
    btn.appendChild(labelSpan);

    if (active) {
      const check = document.createElement("span");
      check.className = "modal-option-check";
      check.textContent = "✓";
      btn.appendChild(check);
    }
    btn.addEventListener("click", () => {
      pickerModal.classList.add("hidden");
      onSelect(opt.value);
    });
    pickerOptionsEl.appendChild(btn);
  }
  pickerModal.classList.remove("hidden");
}

pickerCancel.addEventListener("click", () => pickerModal.classList.add("hidden"));
pickerCloseX.addEventListener("click", () => pickerModal.classList.add("hidden"));
pickerModal.addEventListener("click", (ev) => {
  if (ev.target === pickerModal) pickerModal.classList.add("hidden");
});

function openConfirmModal(
  title: string,
  desc: string,
  targetText: string,
  okLabel: string,
  onConfirm: () => Promise<void>
): void {
  confirmTitle.textContent = title;
  confirmDesc.textContent = desc;
  confirmTarget.textContent = targetText;
  confirmCancel.textContent = UI_STRINGS.cancel;
  confirmOk.textContent = okLabel;
  pendingConfirmAction = onConfirm;
  confirmModal.classList.remove("hidden");
}

confirmCancel.addEventListener("click", () => {
  pendingConfirmAction = null;
  confirmModal.classList.add("hidden");
});
confirmModal.addEventListener("click", (ev) => {
  if (ev.target === confirmModal) {
    pendingConfirmAction = null;
    confirmModal.classList.add("hidden");
  }
});
confirmOk.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  const action = pendingConfirmAction;
  pendingConfirmAction = null;
  confirmModal.classList.add("hidden");
  if (action) void action();
});

function updatePhoneLabels(): void {
  const findName = (id: string, fallback: string) =>
    knownDevices.find((d) => d.phone_id === id)?.phone_name ?? fallback;
  fillPhoneLabel.textContent = selectedFillPhoneId
    ? findName(selectedFillPhoneId, UI_STRINGS.mostRecentPhone)
    : UI_STRINGS.mostRecentPhone;
  savePhoneLabel.textContent = selectedSavePhoneId
    ? findName(selectedSavePhoneId, UI_STRINGS.choosePhone)
    : UI_STRINGS.choosePhone;
  genPhoneLabel.textContent = selectedGenPhoneId
    ? findName(selectedGenPhoneId, UI_STRINGS.choosePhone)
    : UI_STRINGS.choosePhone;
}

fillPhoneBtn.addEventListener("click", () => {
  const opts = [
    { value: "", label: UI_STRINGS.mostRecentPhone },
    ...knownDevices.map((d) => ({ value: d.phone_id, label: d.phone_name || d.phone_id })),
  ];
  openPickerModal(UI_STRINGS.phone, opts, selectedFillPhoneId, (val) => {
    selectedFillPhoneId = val;
    updatePhoneLabels();
  });
});

savePhoneBtn.addEventListener("click", () => {
  const opts = knownDevices.map((d) => ({ value: d.phone_id, label: d.phone_name || d.phone_id }));
  if (opts.length === 0) return;
  openPickerModal(UI_STRINGS.phone, opts, selectedSavePhoneId, (val) => {
    selectedSavePhoneId = val;
    updatePhoneLabels();
  });
});

genPhoneBtn.addEventListener("click", () => {
  const opts = knownDevices.map((d) => ({ value: d.phone_id, label: d.phone_name || d.phone_id }));
  if (opts.length === 0) return;
  openPickerModal(UI_STRINGS.phone, opts, selectedGenPhoneId, (val) => {
    selectedGenPhoneId = val;
    updatePhoneLabels();
    updateGenButtonState();
  });
});

function setSaveMode(mode: SaveMode): void {
  selectedSaveMode = mode;
  saveModeCreate.classList.toggle("active", mode === "create");
  saveModeReplace.classList.toggle("active", mode === "replace");
  saveAccountLabel.classList.toggle("hidden", mode !== "replace");
}

saveModeCreate.addEventListener("click", () => setSaveMode("create"));
saveModeReplace.addEventListener("click", () => setSaveMode("replace"));

function setGenMode(mode: SaveMode): void {
  selectedGenMode = mode;
  genModeCreate.classList.toggle("active", mode === "create");
  genModeReplace.classList.toggle("active", mode === "replace");
  updateGenButtonState();
}

genModeCreate.addEventListener("click", () => setGenMode("create"));
genModeReplace.addEventListener("click", () => setGenMode("replace"));

genPolicyToggle.addEventListener("click", () => {
  const hidden = genPolicyDrawer.classList.toggle("hidden");
  genPolicyChevron.textContent = hidden ? "▾" : "▴";
});

function setFeedback(text: string | null, kind: "ok" | "err" = "ok"): void {
  if (!text) {
    fillStatusEl.classList.add("hidden");
    fillStatusEl.textContent = "";
    return;
  }
  fillStatusEl.textContent = text;
  fillStatusEl.className = `feedback ${kind}`;
}

function setDevicesFeedback(text: string | null, kind: "ok" | "err" = "ok"): void {
  if (!text) {
    devicesFeedbackEl.classList.add("hidden");
    devicesFeedbackEl.textContent = "";
    return;
  }
  devicesFeedbackEl.textContent = text;
  devicesFeedbackEl.className = `feedback ${kind}`;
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
  knownDevices = devices;
  if (!devices.some((d) => d.phone_id === selectedFillPhoneId)) selectedFillPhoneId = "";
  if (!devices.some((d) => d.phone_id === selectedSavePhoneId)) selectedSavePhoneId = devices[0]?.phone_id ?? "";
  if (!devices.some((d) => d.phone_id === selectedGenPhoneId)) selectedGenPhoneId = devices[0]?.phone_id ?? "";
  updatePhoneLabels();
  fillPhonePicker.classList.toggle("hidden", devices.length < 2);
  devicesListEl.textContent = "";

  if (devices.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state";
    empty.textContent = UI_STRINGS.noPairedPhones;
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
    removeBtn.textContent = UI_STRINGS.remove;
    removeBtn.addEventListener("click", () => {
      openConfirmModal(
        UI_STRINGS.removeDeviceTitle,
        UI_STRINGS.removeDeviceDesc,
        `${device.phone_name || "Phone"} (${device.phone_id.slice(0, 12)})`,
        UI_STRINGS.remove,
        async () => {
          removeBtn.disabled = true;
          const res = await sendBg<RemoveDeviceData>({
            type: "LOCALPASS_REMOVE_DEVICE",
            phoneId: device.phone_id,
          });
          if (!res.ok) {
            setDevicesFeedback(res.error ?? "Failed to remove device.", "err");
            removeBtn.disabled = false;
            return;
          }
          await refreshHostStatus();
        }
      );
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
    hostBadge.textContent = UI_STRINGS.disconnected;
    hostBadge.className = "badge badge-err";
    pcMeta.textContent = res.error ?? "Native host com.localpass.helper unreachable";
    pairBtn.disabled = true;
    fillBtn.disabled = true;
    totpBtn.disabled = true;
    renderDevices([]);
    return;
  }

  hostConnected = true;
  hostBadge.textContent = UI_STRINGS.connected;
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
      setDevicesFeedback(UI_STRINGS.pairingExpired, "err");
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
        setDevicesFeedback(
          status.paired ? `Paired with ${status.phone_name ?? "phone"}.` : UI_STRINGS.pairingRejectedOrExpired,
          status.paired ? "ok" : "err"
        );
        await refreshHostStatus();
      }
      return;
    }
    if (!status.session_id || !status.expires_at) return;
    if (!activePairSession) showPairing(status.session_id, status.expires_at, status.listen_addr);
    const awaiting = status.stage === "awaiting_sas";
    if (awaiting) clearQrBlobUrl();
    pairSasEl.textContent = status.sas ?? UI_STRINGS.waitingForPhone;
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
  setDevicesFeedback(null);
  pairBtn.disabled = true;
  const result = await sendBg<StartPairData>({ type: "LOCALPASS_START_PAIR" });
  if (!result.ok || !result.data) {
    setDevicesFeedback(result.error ?? "Failed to start pairing.", "err");
    pairBtn.disabled = !hostConnected;
    await pollPairing();
    return;
  }
  const data = result.data;
  activeQrBlobUrl = URL.createObjectURL(new Blob([data.qr_svg], { type: "image/svg+xml" }));
  pairQrImg.src = activeQrBlobUrl;
  pairSasEl.textContent = UI_STRINGS.waitingForPhone;
  showPairing(data.session_id, data.expires_at, data.listen_addr);
}

async function submitPairDecision(confirmed: boolean): Promise<void> {
  if (!activePairSession || submittedDecision) return;
  submittedDecision = true;
  confirmPairBtn.disabled = true;
  rejectPairBtn.disabled = true;
  const result = await sendBg({
    type: "LOCALPASS_CONFIRM_PAIR",
    sessionId: activePairSession,
    confirmed,
  });
  if (!result.ok) {
    submittedDecision = false;
    setDevicesFeedback(result.error ?? "Failed to submit pairing confirmation.", "err");
  }
  await pollPairing();
}

confirmPairBtn.addEventListener("click", (event) => { if (event.isTrusted) void submitPairDecision(true); });
rejectPairBtn.addEventListener("click", (event) => { if (event.isTrusted) void submitPairDecision(false); });

async function requestFill(action: FillAction): Promise<void> {
  fillBtn.disabled = true;
  totpBtn.disabled = true;
  setFeedback(UI_STRINGS.requestingApproval, "ok");

  const res = await sendBg<{ filledFields: number; origin: string }>({
    type: "LOCALPASS_FILL_ACTIVE_TAB",
    action,
    ...(selectedFillPhoneId ? { phoneId: selectedFillPhoneId } : {}),
  });

  if (!res.ok) {
    setFeedback(res.error ?? UI_STRINGS.fillFailed, "err");
  } else {
    setFeedback(
      `Filled ${res.data?.filledFields ?? 1} field(s) for ${res.data?.origin ?? "tab"}.`,
      "ok"
    );
  }
  await refreshActiveTab();
}

fillBtn.addEventListener("click", (event) => { if (event.isTrusted) void requestFill("login"); });
totpBtn.addEventListener("click", (event) => { if (event.isTrusted) void requestFill("totp"); });

devLocalhostToggle.addEventListener("change", async (event) => {
  if (!event.isTrusted) return;
  const response = await sendBg<ExtensionPreferences>({
    type: "LOCALPASS_SET_PREFERENCES",
    allowDevLocalhost: devLocalhostToggle.checked,
  });
  devLocalhostToggle.checked = response.data?.allowDevLocalhost === true;
  if (!response.ok) setDevicesFeedback(response.error ?? "Could not update developer settings.", "err");
  await refreshActiveTab();
});

pairBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void startPairingFlow();
});

cancelPairBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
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
const saveAccount = document.getElementById("save-account") as HTMLInputElement;
const saveAccountLabel = document.getElementById("save-account-label") as HTMLLabelElement;
const saveFeedback = document.getElementById("save-feedback") as HTMLParagraphElement;
let saveViewTimer: TimerHandle | null = null;
let saveViewPolling = false;
let saveWasReady = false;
let webNavPermission = false;

const genOriginEl = document.getElementById("gen-origin") as HTMLDivElement;
const genIdnBadge = document.getElementById("gen-idn-badge") as HTMLSpanElement;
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

function setSaveFeedback(text: string | null): void {
  if (!text) {
    saveFeedback.classList.add("hidden");
    saveFeedback.textContent = "";
    return;
  }
  saveFeedback.textContent = text;
  saveFeedback.classList.remove("hidden");
}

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
  if (!isWasmReady()) {
    genPolicySummary.textContent = "Loading core...";
    genAlphabetEl.textContent = "";
    genPolicyError.classList.add("hidden");
    return false;
  }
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
    selectedGenPhoneId.length > 0 &&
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
    setGenFeedback(UI_STRINGS.enableSaveBeforeGen, "err");
  } else if (enabled && genFeedback.textContent === UI_STRINGS.enableSaveBeforeGen) {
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
  if (status === "PENDING") return { text: UI_STRINGS.pendingPhoneReview, kind: "ok" };
  if (status === "DONE") return { text: UI_STRINGS.saved, kind: "ok" };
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
    const activeOrPending = state?.status === "READY" || state?.status === "FILLED" || state?.status === "PENDING";
    saveDismiss.disabled = activeOrPending;
    genDismissBtn.disabled = activeOrPending;
    if (state?.status === "READY" && state.expiresAt) {
      saveWasReady = true;
      setSaveFeedback(`Ready for one submission: ${formatCountdown(state.expiresAt - Date.now())}`);
    } else if (state?.status === "FILLED" && state.expiresAt) {
      saveWasReady = true;
      setSaveFeedback(`Filled. Submit on the page (${formatCountdown(state.expiresAt - Date.now())}).`);
    } else if (state?.status === "PARTIALLY_FILLED") {
      saveWasReady = false;
      savePrepare.disabled = !webNavPermission;
      setSaveFeedback("Partially filled. Clear password fields on the page before retrying.");
    } else if (state?.status === "PENDING") {
      saveWasReady = false;
      savePrepare.disabled = true;
      setSaveFeedback(UI_STRINGS.pendingPhoneReview);
    } else if (state?.status === "DONE") {
      saveWasReady = false;
      savePrepare.disabled = !webNavPermission;
      setSaveFeedback(UI_STRINGS.saved);
    } else if (state?.status === "NOT_SAVED") {
      saveWasReady = false;
      savePrepare.disabled = !webNavPermission;
      setSaveFeedback("Not saved. Check the password at the service.");
    } else if (state?.status === "UNKNOWN") {
      saveWasReady = false;
      savePrepare.disabled = !webNavPermission;
      setSaveFeedback("Save status unknown. Check status or the password at the service.");
    } else if (saveWasReady) {
      saveWasReady = false;
      savePrepare.disabled = !webNavPermission;
      setSaveFeedback("Save unavailable. Prepare again.");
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

saveEnable.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void chrome.permissions.request({ permissions: ["webNavigation"] }).then(async (granted) => {
    setSaveFeedback(granted ? "Save enabled. Prepare the next submission." : "Save permission was not granted.");
    await updateSavePermission();
  });
});

saveDisable.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    await Promise.all([
      chrome.permissions.remove({ permissions: ["webNavigation"] }),
      sendSave({ type: "LOCALPASS_SAVE_CANCEL" }),
    ]);
    setSaveFeedback("Save disabled.");
    await updateSavePermission();
  })();
});

savePrepare.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    savePrepare.disabled = true;
    const result = await sendSave({
      type: "LOCALPASS_SAVE_PREPARE",
      phoneId: selectedSavePhoneId,
      mode: selectedSaveMode,
      account: selectedSaveMode === "replace" ? saveAccount.value : "",
    });
    if (!result.ok || !result.data?.expiresAt) {
      setSaveFeedback(result.error ?? "Could not prepare save.");
      await updateSavePermission();
      return;
    }
    await updateSaveView();
  })();
});

saveCancel.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void sendSave({ type: "LOCALPASS_SAVE_CANCEL" }).then(() => {
    setSaveFeedback("Cancellation requested. Check status.");
    void updateSavePermission();
  });
});

saveStatus.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    const result = await sendSave({ type: "LOCALPASS_SAVE_STATUS" });
    await updateSaveView();
    const status = result.data?.status ?? "UNKNOWN";
    setSaveFeedback(
      status === "DONE"
        ? "Saved after phone approval."
        : status === "PENDING"
          ? "Waiting for phone review."
          : status === "NOT_SAVED"
            ? "Not saved. Check the password at the service."
            : status === "READY"
              ? "Ready for one submission."
              : "Status unknown. Check the password at the service."
    );
  })();
});

saveDismiss.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    const result = await sendSave({ type: "LOCALPASS_SAVE_DISMISS" });
    await updateSavePermission();
    await updateSaveView();
    setSaveFeedback(result.ok ? "Result dismissed." : (result.error ?? "Save is still active."));
  })();
});

for (const el of [
  genAccount, genLength, genExcluded,
  genUpperEn, genUpperReq, genLowerEn, genLowerReq,
  genDigitsEn, genDigitsReq, genPunctEn, genPunctReq,
  genConfirmRules, genConfirmRecovery,
]) {
  el.addEventListener("input", updateGenButtonState);
  el.addEventListener("change", updateGenButtonState);
}

genFillBtn.addEventListener("click", (event) => {
  if (!event.isTrusted || genBusy || !isWasmReady()) return;
  void (async () => {
    genBusy = true;
    updateGenButtonState();
    try {
      const policy = readUiPolicy();
      const result = await sendSave({
        type: "LOCALPASS_GEN_PREPARE_AND_FILL",
        phoneId: selectedGenPhoneId,
        mode: selectedGenMode,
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
  void (async () => {
    const result = await sendSave({ type: "LOCALPASS_SAVE_STATUS" });
    await updateSaveView();
    const status = result.data?.status ?? "UNKNOWN";
    const msg = formatGenStatusText(status, result.data?.expiresAt);
    setGenFeedback(msg?.text ?? "Save status unknown. Check status or the password at the service.", msg?.kind ?? "err");
  })();
});

genDismissBtn.addEventListener("click", (event) => {
  if (!event.isTrusted) return;
  void (async () => {
    const result = await sendSave({ type: "LOCALPASS_SAVE_DISMISS" });
    await updateSavePermission();
    await updateSaveView();
    setGenFeedback(result.ok ? null : (result.error ?? "Save is still active."), result.ok ? "ok" : "err");
  })();
});

async function init(): Promise<void> {
  applyI18n();
  setSaveMode("create");
  setGenMode("create");
  genFillBtn.disabled = true;
  await ensureWasmReady();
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
