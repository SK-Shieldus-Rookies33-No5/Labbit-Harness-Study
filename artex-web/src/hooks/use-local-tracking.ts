"use client";

import { useSyncExternalStore } from "react";

import {
  EMPTY_RECORDS,
  mutateTrackingRecords,
  parseTrackingRecords,
  STORAGE_KEY,
  type TrackingRecords,
} from "@/lib/local-tracking";

type Snapshot = { state: "loading" | "unavailable" | "ready"; records: TrackingRecords };

const CHANGE_EVENT = "artex-local-tracking-changed";
const loading: Snapshot = { state: "loading", records: EMPTY_RECORDS };
const unavailable: Snapshot = { state: "unavailable", records: EMPTY_RECORDS };
let cachedRaw: string | null | undefined;
let cachedSnapshot = unavailable;

function getSnapshot() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (cachedRaw !== raw) {
      cachedRaw = raw;
      cachedSnapshot = unavailable;
      cachedSnapshot = { state: "ready", records: parseTrackingRecords(raw) };
    }
    return cachedSnapshot;
  } catch {
    return unavailable;
  }
}

function getServerSnapshot() {
  return loading;
}

function subscribe(listener: () => void) {
  function onStorage(event: StorageEvent) {
    if (event.key === STORAGE_KEY || event.key === null) listener();
  }
  window.addEventListener("storage", onStorage);
  window.addEventListener(CHANGE_EVENT, listener);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener(CHANGE_EVENT, listener);
  };
}

export function useLocalTracking() {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

export async function updateLocalTracking(command: Parameters<typeof mutateTrackingRecords>[1]) {
  const persist = () => mutateTrackingRecords(window.localStorage, command);
  if (navigator.locks) {
    await navigator.locks.request(STORAGE_KEY, persist);
  } else {
    persist();
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
}
