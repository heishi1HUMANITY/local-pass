export interface SenderTabInfo {
  id?: number;
  url?: string;
  active?: boolean;
  windowId?: number;
}

export interface MessageSenderInfo {
  id?: string;
  isPopupContext: boolean;
  tab?: SenderTabInfo;
  frameId?: number;
  documentId?: string;
  origin?: string;
  url?: string;
}

declare const VERIFIED_SENDER_BRAND: unique symbol;

export interface VerifiedPopupSender {
  readonly [VERIFIED_SENDER_BRAND]: "popup";
  readonly kind: "popup";
  readonly id?: string;
}

export interface VerifiedContentSender {
  readonly [VERIFIED_SENDER_BRAND]: "content";
  readonly kind: "content";
  readonly id?: string;
  readonly tab: SenderTabInfo & { readonly id: number };
  readonly frameId: number;
  readonly documentId?: string;
  readonly origin?: string;
  readonly url?: string;
}

export interface VerifiedTopFrameContentSender {
  readonly [VERIFIED_SENDER_BRAND]: "content-top-frame";
  readonly kind: "content-top-frame";
  readonly id: string;
  readonly tab: SenderTabInfo & { readonly id: number };
  readonly frameId: 0;
  readonly documentId?: string;
  readonly origin?: string;
  readonly url?: string;
}

export type VerifiedMessageSender = VerifiedPopupSender | VerifiedContentSender;

export type SenderPolicy =
  | "popup"
  | "content"
  | "content-explicit-frame"
  | "popup-or-content";

export function isVerifiedPopupChromeSender(sender: chrome.runtime.MessageSender): boolean {
  return (
    sender.id === chrome.runtime.id &&
    sender.tab === undefined &&
    sender.url === chrome.runtime.getURL("popup.html")
  );
}

export function verifyPopupChromeSender(
  sender: chrome.runtime.MessageSender
): VerifiedPopupSender | null {
  if (!isVerifiedPopupChromeSender(sender)) {
    return null;
  }
  return Object.freeze({
    kind: "popup" as const,
    id: sender.id,
  }) as VerifiedPopupSender;
}

export function verifyContentChromeSender(
  sender: chrome.runtime.MessageSender
): VerifiedContentSender | null {
  if (
    sender.id !== chrome.runtime.id ||
    !sender.tab ||
    typeof sender.tab.id !== "number" ||
    !Number.isInteger(sender.frameId) ||
    (sender.frameId ?? -1) < 0
  ) {
    return null;
  }
  return Object.freeze({
    kind: "content" as const,
    id: sender.id,
    tab: {
      id: sender.tab.id,
      url: sender.tab.url,
      active: sender.tab.active,
      windowId: sender.tab.windowId,
    },
    frameId: sender.frameId as number,
    documentId: sender.documentId,
    origin: sender.origin,
    url: sender.url,
  }) as VerifiedContentSender;
}

export function verifyTopFrameContentChromeSender(
  sender: chrome.runtime.MessageSender
): VerifiedTopFrameContentSender | null {
  const verified = verifyContentChromeSender(sender);
  if (!verified || verified.frameId !== 0 || typeof verified.id !== "string") {
    return null;
  }
  return Object.freeze({
    kind: "content-top-frame" as const,
    id: verified.id,
    tab: verified.tab,
    frameId: 0 as const,
    documentId: verified.documentId,
    origin: verified.origin,
    url: verified.url,
  }) as VerifiedTopFrameContentSender;
}

export function toMessageSenderInfo(sender: chrome.runtime.MessageSender): MessageSenderInfo {
  const verifiedPopup = verifyPopupChromeSender(sender);
  return {
    id: sender.id,
    isPopupContext: verifiedPopup !== null,
    tab: sender.tab
      ? {
          id: sender.tab.id,
          url: sender.tab.url,
          active: sender.tab.active,
          windowId: sender.tab.windowId,
        }
      : undefined,
    frameId: sender.frameId,
    documentId: sender.documentId,
    origin: sender.origin,
    url: sender.url,
  };
}

function toVerifiedPopup(sender: MessageSenderInfo): VerifiedPopupSender | null {
  if (sender.isPopupContext !== true || sender.tab?.id != null || sender.tab !== undefined) {
    return null;
  }
  return Object.freeze({
    kind: "popup" as const,
    id: sender.id,
  }) as VerifiedPopupSender;
}

function toVerifiedContent(
  sender: MessageSenderInfo,
  requireExplicitFrameId: boolean
): VerifiedContentSender | null {
  if (sender.isPopupContext === true || sender.tab?.id == null || typeof sender.tab.id !== "number") {
    return null;
  }
  if (requireExplicitFrameId) {
    if (!Number.isInteger(sender.frameId) || (sender.frameId ?? -1) < 0) {
      return null;
    }
  } else if (
    sender.frameId !== undefined &&
    (!Number.isInteger(sender.frameId) || sender.frameId < 0)
  ) {
    return null;
  }
  const frameId = typeof sender.frameId === "number" ? sender.frameId : 0;
  return Object.freeze({
    kind: "content" as const,
    id: sender.id,
    tab: {
      id: sender.tab.id,
      url: sender.tab.url,
      active: sender.tab.active,
      windowId: sender.tab.windowId,
    },
    frameId,
    documentId: sender.documentId,
    origin: sender.origin,
    url: sender.url,
  }) as VerifiedContentSender;
}

export function authorizeMessageSenderInfo(
  policy: "popup",
  sender: MessageSenderInfo,
  expectedExtensionId?: string
): VerifiedPopupSender | null;
export function authorizeMessageSenderInfo(
  policy: "content" | "content-explicit-frame",
  sender: MessageSenderInfo,
  expectedExtensionId?: string
): VerifiedContentSender | null;
export function authorizeMessageSenderInfo(
  policy: "popup-or-content",
  sender: MessageSenderInfo,
  expectedExtensionId?: string
): VerifiedMessageSender | null;
export function authorizeMessageSenderInfo(
  policy: SenderPolicy,
  sender: MessageSenderInfo,
  expectedExtensionId?: string
): VerifiedMessageSender | null;
export function authorizeMessageSenderInfo(
  policy: SenderPolicy,
  sender: MessageSenderInfo,
  expectedExtensionId?: string
): VerifiedMessageSender | null {
  if (expectedExtensionId !== undefined && sender.id !== expectedExtensionId) {
    return null;
  }
  switch (policy) {
    case "popup":
      return toVerifiedPopup(sender);
    case "content":
      return toVerifiedContent(sender, false);
    case "content-explicit-frame":
      return toVerifiedContent(sender, true);
    case "popup-or-content":
      return toVerifiedPopup(sender) ?? toVerifiedContent(sender, false);
  }
}

export function dispatchWithVerifiedSender<
  TReq extends { type: string },
  TRes,
>(params: {
  message: TReq;
  sender: MessageSenderInfo;
  expectedExtensionId?: string;
  policyMap: Readonly<Record<string, SenderPolicy>>;
  onUnknown: (message: TReq) => TRes;
  onForbidden: (message: TReq, policy: SenderPolicy) => TRes;
  onPopup: (message: TReq, verified: VerifiedPopupSender) => TRes;
  onContent: (message: TReq, verified: VerifiedContentSender) => TRes;
}): TRes {
  const { message, sender, expectedExtensionId, policyMap, onUnknown, onForbidden, onPopup, onContent } = params;
  if (!Object.prototype.hasOwnProperty.call(policyMap, message.type)) {
    return onUnknown(message);
  }
  const policy = policyMap[message.type];
  if (!policy) {
    return onUnknown(message);
  }
  const verified = authorizeMessageSenderInfo(policy, sender, expectedExtensionId);
  if (!verified) {
    return onForbidden(message, policy);
  }
  return verified.kind === "popup" ? onPopup(message, verified) : onContent(message, verified);
}
