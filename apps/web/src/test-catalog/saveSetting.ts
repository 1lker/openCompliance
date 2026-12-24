import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { applyListChanges, saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { changeSetting, type SettingChange, type TestSetting } from "./settings";
import { readRule } from "./transport";

/** The names a list setting holds now; none while nothing is set. */
function namesOf({ current }: TestSetting): string[] {
  const value = current.state === "operator" || current.state === "default" ? current.value : null;
  return value?.kind === "names" ? value.names : [];
}

/** What a `name=value` entry gives a value to; null for a plain name. */
function entryKey(entry: string): string | null {
  return entry.includes("=") ? entry.slice(0, entry.indexOf("=")).trim().toLowerCase() : null;
}

/** The names that a list of `name=value` entries gives two values, which nobody but the person can choose between. */
function keysWithTwoValues(entries: readonly string[]): Set<string> {
  const seen = new Set<string>();
  const twice = new Set<string>();
  for (const key of entries.map(entryKey)) {
    if (key === null) continue;
    if (seen.has(key)) twice.add(key);
    seen.add(key);
  }
  return twice;
}

/** The person's change on the list as read: only the names they added or removed differ. */
function changeOver(setting: TestSetting, change: SettingChange, read: TestSetting): SettingChange {
  const expectedNames = namesOf(read);
  if (change.state !== "operator" || change.value.kind !== "names") return { ...change, expectedNames };
  return {
    state: "operator",
    value: { kind: "names", names: applyListChanges(namesOf(setting), change.value.names, expectedNames) },
    expectedNames,
  };
}

/** The names whose value both the person and someone else changed. */
function contested(setting: TestSetting, change: SettingChange, saved: TestSetting): Set<string> {
  const next = changeOver(setting, change, saved);
  return keysWithTwoValues(next.state === "operator" && next.value.kind === "names" ? next.value.names : []);
}

/**
 * The list an open form goes on from once the person was told that `saved` differs: their next save replaces the value
 * they were told about, and still leaves alone whatever else changed.
 */
export function settingOnceTold(setting: TestSetting, change: SettingChange, saved: TestSetting): TestSetting {
  const told = contested(setting, change, saved);
  const isTold = (entry: string) => told.has(entryKey(entry) ?? "");
  const names = [...namesOf(setting).filter((entry) => !isTold(entry)), ...namesOf(saved).filter(isTold)];
  return { ...saved, current: { state: "operator", value: { kind: "names", names } } };
}

/**
 * Saves one setting of a test and returns the test's settings after it. For a list, names that someone else added or
 * removed since `setting` was read stay that way. A change of the whole list, or one that gives a name a second
 * value, stops with `RecordChangedError` instead.
 */
export async function saveSetting(
  access: WorkspaceAccess,
  ruleId: string,
  setting: TestSetting,
  change: SettingChange,
  signal?: AbortSignal,
): Promise<TestSetting[]> {
  if (setting.kind !== "names") return changeSetting(access, ruleId, setting.key, change, signal);
  return saveOverRead({
    opened: setting,
    save: (read) => changeSetting(access, ruleId, setting.key, changeOver(setting, change, read), signal),
    reload: async () => {
      const { settings } = await readRule(access, ruleId, null, signal ?? withRequestTimeout());
      const saved = settings.find(({ key }) => key === setting.key);
      if (!saved) throw new ApiError(404);
      return saved;
    },
    changesForm: (saved) => change.state !== "operator" || contested(setting, change, saved).size > 0,
  });
}
