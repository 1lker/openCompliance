import { translate } from "../i18n/controlsFrameworks";
import type { FrameworkLevel } from "./transport";

/** Each level by the mark its framework gives it. */
const LEVEL_NAMES: Record<string, () => string> = {
  low: () => translate("frameworkLevel.lowBaseline"),
  moderate: () => translate("frameworkLevel.moderateBaseline"),
  high: () => translate("frameworkLevel.highBaseline"),
};

/** `L2`, `ML1`, `IG3`, `B` or `2` in words. */
function numberedName(level: string): string {
  const [, family, value = level] = /^(L|ML|IG)?([A-D]|\d)$/.exec(level) ?? [];
  if (value === level && /^[A-D]$/.test(level)) return translate("frameworkLevel.class", { value });
  if (family === "ML") return translate("frameworkLevel.maturity", { value });
  if (family === "IG") return translate("frameworkLevel.group", { value });
  return translate("frameworkLevel.number", { value });
}

/** A framework's level as its own text names it, such as "Moderate baseline" or "Level 2". */
export function frameworkLevelName({ level, withPrivacy }: Pick<FrameworkLevel, "level" | "withPrivacy">): string {
  const name = Object.hasOwn(LEVEL_NAMES, level) ? LEVEL_NAMES[level]!() : numberedName(level);
  return withPrivacy ? translate("frameworkLevel.withPrivacy", { value: name }) : name;
}
