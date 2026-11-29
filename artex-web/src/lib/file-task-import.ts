// A catalog filename is only a lookup key. Never use it as an arbitrary path or POST body.
export function harnessJobIdFromFile(file: string): string | null {
  if (!file.endsWith(".json")) return null;
  const id = file.slice(0, -5);
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id) && !id.includes("..") ? id : null;
}
