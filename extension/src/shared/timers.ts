export interface TimerHandle {
  cancel(): void;
}

/**
 * Schedules a UI-only timeout (e.g., transient toast dismissal).
 * Never use timers for protocol synchronization or race-condition workarounds.
 */
export function scheduleUiTimeout(
  callback: () => void,
  delayMs: number
): TimerHandle {
  const id = globalThis.setTimeout(callback, delayMs);
  return {
    cancel() {
      globalThis.clearTimeout(id);
    },
  };
}

/**
 * Starts a UI-only polling/countdown interval (e.g., pairing QR countdown).
 */
export function startUiInterval(
  callback: () => void,
  intervalMs: number
): TimerHandle {
  const id = globalThis.setInterval(callback, intervalMs);
  return {
    cancel() {
      globalThis.clearInterval(id);
    },
  };
}

export function clearTimer(handle: TimerHandle | null): null {
  handle?.cancel();
  return null;
}
