type Listener = () => void;

const listeners = new Set<Listener>();
let currentSecond = Math.floor(Date.now() / 1000);
let timerId: number | null = null;
let visibilityBound = false;

function clearClockTimer() {
  if (timerId !== null) {
    window.clearTimeout(timerId);
    timerId = null;
  }
}

function notifyListeners() {
  for (const listener of listeners) {
    listener();
  }
}

function syncClockNow() {
  const nextSec = Math.floor(Date.now() / 1000);
  if (nextSec !== currentSecond) {
    currentSecond = nextSec;
    notifyListeners();
  }
}

function scheduleNextTick() {
  clearClockTimer();
  if (listeners.size === 0 || (typeof document !== "undefined" && document.hidden)) {
    return;
  }
  const msToNextSecond = 1000 - (Date.now() % 1000) + 12;
  timerId = window.setTimeout(() => {
    timerId = null;
    if (listeners.size === 0 || (typeof document !== "undefined" && document.hidden)) {
      return;
    }
    syncClockNow();
    scheduleNextTick();
  }, msToNextSecond);
}

function handleVisibilityOrFocus() {
  if (listeners.size === 0) {
    return;
  }
  if (document.hidden) {
    clearClockTimer();
  } else {
    syncClockNow();
    scheduleNextTick();
  }
}

function attachGlobalListeners() {
  if (visibilityBound || typeof document === "undefined") {
    return;
  }
  visibilityBound = true;
  document.addEventListener("visibilitychange", handleVisibilityOrFocus);
  window.addEventListener("focus", handleVisibilityOrFocus);
}

function detachGlobalListeners() {
  if (!visibilityBound || typeof document === "undefined") {
    return;
  }
  visibilityBound = false;
  document.removeEventListener("visibilitychange", handleVisibilityOrFocus);
  window.removeEventListener("focus", handleVisibilityOrFocus);
}

export function subscribeSecondClock(listener: Listener): () => void {
  listeners.add(listener);
  if (listeners.size === 1) {
    currentSecond = Math.floor(Date.now() / 1000);
    attachGlobalListeners();
    scheduleNextTick();
  }

  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      clearClockTimer();
      detachGlobalListeners();
    }
  };
}

export function getSecondClockSnapshot(): number {
  return currentSecond;
}
