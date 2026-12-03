import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PROFILE_KEY = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_PROFILE_PROVIDERS = 32;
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
      // The harness rejects required_work (src/base_harness/run_plan.py), so a file that still
      // declares it is an error here too; otherwise it would look valid only in this list.
      if (Object.hasOwn(config, "required_work")) throw new Error("Unsupported required_work");
      // Only match providers already indexed; never open a path supplied by an experiment.
      const pick = (role) => {
        const ref = typeof role === "string" ? role : config.provider_file;
        return (typeof ref === "string" ? models.get(resolve(experiments, ref)) : null) ?? null;
      };
      // Strictly validate the per-profile declarations; any violation invalidates the whole task.
      let profileFiles = [];
      if (config.worker_profile_provider_files !== undefined) {
        const declared = config.worker_profile_provider_files;
        if (declared === null || typeof declared !== "object" || Array.isArray(declared)) {
          throw new Error("Invalid worker_profile_provider_files");
        }
        profileFiles = Object.entries(declared);
        if (
          profileFiles.length > MAX_PROFILE_PROVIDERS ||
          profileFiles.some(([id, ref]) => !PROFILE_KEY.test(id) || id === "reporting_audit" || typeof ref !== "string")
        ) {
          throw new Error("Invalid worker_profile_provider_files");
        }
      }
      const profileProviders = Object.create(null);
      for (const [id, ref] of profileFiles) profileProviders[id] = models.get(resolve(experiments, ref)) ?? null;
      const planner = pick(config.planner_provider_file);
      const worker = pick(config.worker_provider_file);
      tasks.push({
        file,
        name: config.name,
        objective: config.objective,
        target: new URL(config.target.base_url).origin,
        provider: worker,
        planner_provider: planner,
        worker_provider: worker,
        ...(profileFiles.length ? { worker_profile_providers: { ...profileProviders } } : {}),
      });
    } catch {
      tasks.push({ file, error: true });
    }
  }
  return tasks;
}
