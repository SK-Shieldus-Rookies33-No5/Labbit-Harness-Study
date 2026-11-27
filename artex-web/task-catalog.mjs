import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));

async function jsonFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  return entries.filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
    .map((entry) => entry.name).sort();
}

async function readConfig(path, schema) {
  const data = JSON.parse(await readFile(path, "utf8"));
  if (data?.schema_version !== schema) throw new Error("Unsupported configuration");
  return data;
}

export async function loadTaskCatalog(base = root) {
  const experiments = join(base, "experiments");
  const providers = join(base, "providers");
  const models = new Map();
  for (const file of await jsonFiles(providers)) {
    const path = resolve(providers, file);
    try {
      const { model } = await readConfig(path, "provider-1");
      if (typeof model === "string" && model.trim()) models.set(path, { file, model });
    } catch {
      // A task referencing this file will report an unresolved provider.
    }
  }
  const tasks = [];
  for (const file of await jsonFiles(experiments)) {
    try {
      const config = await readConfig(join(experiments, file), "experiment-1");
      if (typeof config.name !== "string" || typeof config.objective !== "string") {
        throw new Error("Missing task description");
      }
      // Only match providers already indexed; never open a path supplied by an experiment.
      const provider = typeof config.provider_file === "string"
        ? models.get(resolve(experiments, config.provider_file)) : null;
      tasks.push({ file, name: config.name, objective: config.objective,
        target: new URL(config.target.base_url).origin, provider: provider ?? null });
    } catch {
      tasks.push({ file, error: true });
    }
  }
  return tasks;
}
