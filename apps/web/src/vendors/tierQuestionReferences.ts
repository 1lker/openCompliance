import type { PackSummary } from "../framework-packs/transport";

const KNOWN_SOURCE_FRAMEWORKS: ReadonlyArray<{
  pattern: RegExp;
  frameworks: readonly string[];
}> = [
  { pattern: /\bISO(?:\/IEC)?\s*27001\b/i, frameworks: ["iso-iec-27001"] },
  { pattern: /\bSOC\s*2\b/i, frameworks: ["aicpa-soc2-security"] },
  { pattern: /\bUK\s+GDPR\b/i, frameworks: ["uk-gdpr"] },
  { pattern: /\bGDPR\b/i, frameworks: ["eu-gdpr", "uk-gdpr"] },
];

function segmentMatchesActivePacks(
  segment: string,
  activeIds: ReadonlySet<string>,
  activePacks: readonly Pick<PackSummary, "framework" | "name">[],
): boolean {
  for (const rule of KNOWN_SOURCE_FRAMEWORKS) {
    if (rule.pattern.test(segment)) {
      return rule.frameworks.some((id) => activeIds.has(id));
    }
  }
  const lower = segment.toLowerCase();
  return activePacks.some((pack) => {
    const name = pack.name.trim().toLowerCase();
    const framework = pack.framework.trim().toLowerCase();
    return (name.length > 0 && lower.includes(name))
      || (framework.length > 0 && lower.includes(framework));
  });
}

/**
 * Filters semicolon-separated framework clause references in a tier question's `source`
 * to only the frameworks currently active in the workspace.
 */
export function activeTierQuestionReferences(
  source: string,
  packs: readonly Pick<PackSummary, "framework" | "name" | "active">[],
): string | null {
  const activePacks = packs.filter((pack) => pack.active);
  if (activePacks.length === 0) return null;
  const activeIds = new Set(activePacks.map((pack) => pack.framework));
  const matched = source
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && segmentMatchesActivePacks(part, activeIds, activePacks));
  return matched.length > 0 ? matched.join("; ") : null;
}
