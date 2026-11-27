import { z } from "zod";

export const STORAGE_KEY = "artex-local-tracking-v1";
export const PROFILE_FORMATS = ["openai", "openai-responses", "anthropic", "gemini", "ollama", "other"] as const;
export const TRACKING_STATUSES = ["open", "in_progress", "completed"] as const;

const requiredText = (max: number) => z.string().trim().min(1).max(max);
const profileFields = z.object({
  name: requiredText(100),
  format: z.enum(PROFILE_FORMATS),
  model: requiredText(150),
});
const profile = profileFields.extend({ id: z.uuid() });
const status = z.enum(TRACKING_STATUSES);
const taskFields = z.object({
  name: requiredText(100),
  goal: requiredText(1000),
  description: z.string().trim().max(4000),
});
const task = taskFields.extend({
  id: z.string().regex(/^local-[a-f0-9-]+$/),
  profile: profile.nullable(),
  history: z.array(z.object({ status, at: z.iso.datetime() })).nonempty(),
});
const records = z.object({
  profiles: z.array(profile),
  defaultProfileId: z.uuid().nullable(),
  tasks: z.array(task),
});

export type ProfileFields = z.infer<typeof profileFields>;
export type LocalProfile = z.infer<typeof profile>;
export type TaskFields = z.infer<typeof taskFields>;
export type TrackingTask = z.infer<typeof task>;
export type TrackingStatus = z.infer<typeof status>;
export type TrackingRecords = z.infer<typeof records>;

type Store = Pick<Storage, "getItem" | "setItem">;
type Command =
  | { type: "saveProfile"; id?: string; fields: ProfileFields }
  | { type: "setDefault" | "deleteProfile"; id: string }
  | { type: "createTask"; profileId: string | null; fields: TaskFields }
  | { type: "editTask"; id: string; fields: TaskFields }
  | { type: "setStatus"; id: string; status: TrackingStatus }
  | { type: "deleteTask"; id: string };

export const EMPTY_RECORDS: TrackingRecords = { profiles: [], defaultProfileId: null, tasks: [] };

export function parseTrackingRecords(raw: string | null): TrackingRecords {
  return raw === null ? EMPTY_RECORDS : records.parse(JSON.parse(raw));
}

export function currentTrackingStatus(item: TrackingTask) {
  return item.history[item.history.length - 1];
}

function newId() {
  // getRandomValues is also available when the app is served over HTTP on a LAN.
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

export function mutateTrackingRecords(storage: Store, command: Command) {
  const current = structuredClone(parseTrackingRecords(storage.getItem(STORAGE_KEY)));
  switch (command.type) {
    case "saveProfile": {
      const fields = profileFields.parse(command.fields);
      if (command.id) {
        const index = current.profiles.findIndex((item) => item.id === command.id);
        if (index === -1) throw new Error("Unknown profile");
        current.profiles[index] = { ...fields, id: command.id };
      } else {
        const id = newId();
        current.profiles.push({ ...fields, id });
        current.defaultProfileId ??= id;
      }
      break;
    }
    case "setDefault":
      if (!current.profiles.some((item) => item.id === command.id)) throw new Error("Unknown profile");
      current.defaultProfileId = command.id;
      break;
    case "deleteProfile": {
      current.profiles = current.profiles.filter((item) => item.id !== command.id);
      if (current.defaultProfileId === command.id) current.defaultProfileId = null;
      break;
    }
    case "createTask": {
      const selected = current.profiles.find((item) => item.id === command.profileId);
      if (command.profileId && !selected) throw new Error("Unknown profile");
      current.tasks.unshift({
        ...taskFields.parse(command.fields),
        id: `local-${newId()}`,
        profile: selected ?? null,
        history: [{ status: "open", at: new Date().toISOString() }],
      });
      break;
    }
    case "editTask":
    case "setStatus": {
      const item = current.tasks.find((entry) => entry.id === command.id);
      if (!item) throw new Error("Unknown task");
      if (command.type === "editTask") {
        Object.assign(item, taskFields.parse(command.fields));
      } else {
        const next = status.parse(command.status);
        if (currentTrackingStatus(item).status === next) return;
        item.history.push({ status: next, at: new Date().toISOString() });
      }
      break;
    }
    case "deleteTask":
      current.tasks = current.tasks.filter((item) => item.id !== command.id);
      break;
  }
  storage.setItem(STORAGE_KEY, JSON.stringify(current));
}
