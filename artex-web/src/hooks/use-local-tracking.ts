"use client";

import { useSyncExternalStore } from "react";

import {
  EMPTY_RECORDS,
  mutateTrackingRecords,
  parseTrackingRecords,
  STORAGE_KEY,
  type TrackingRecords,
} from "@/lib/local-tracking";

type LegacySnapshot = { state: "loading" | "unavailable" | "ready"; records: TrackingRecords };
type Snapshot = LegacySnapshot | { state: "invalid"; records: TrackingRecords };

const CHANGE_EVENT = "artex-local-tracking-changed";
const loading: Snapshot = { state: "loading", records: EMPTY_RECORDS };
const unavailable: LegacySnapshot = { state: "unavailable", records: EMPTY_RECORDS };
const invalid: Snapshot = { state: "invalid", records: EMPTY_RECORDS };
let cachedRaw: string | null | undefined;
let cachedSnapshot: Snapshot = unavailable;

function getSnapshot() {
  let raw: string | null;
  try {
    raw = window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return unavailable;
  }
  if (cachedRaw !== raw) {
    cachedRaw = raw;
    try {
      cachedSnapshot = { state: "ready", records: parseTrackingRecords(raw) };
    } catch {
      cachedSnapshot = invalid;
    }
  }
  return cachedSnapshot;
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

export function useLocalTrackingSnapshot() {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

export function useLocalTracking(): LegacySnapshot {
  const snapshot = useLocalTrackingSnapshot();
  return snapshot.state === "invalid" ? unavailable : snapshot;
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
