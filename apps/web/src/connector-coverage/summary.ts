import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import type { CoverageConnector } from "./transport";

const SHORT_FRAMEWORK_NAMES: Record<string, string> = {
  "aicpa-soc2-security": "SOC 2",
  "aicpa-soc2-availability": "SOC 2 Availability",
  "aicpa-soc2-confidentiality": "SOC 2 Confidentiality",
  "aicpa-soc2-processing-integrity": "SOC 2 Processing Integrity",
  "aicpa-soc2-privacy": "SOC 2 Privacy",
  "iso-iec-27001": "ISO 27001",
  "eu-gdpr": "GDPR",
  "uk-gdpr": "UK GDPR",
  "tr-kvkk": "KVKK",
  "tr-big-rehberi": "BİG Rehberi",
  "au-essential-eight": "Essential Eight",
  "eu-nis2": "NIS2",
  "eu-dora": "DORA",
  "eu-ai-act": "EU AI Act",
  "eu-cra": "EU CRA",
  "uk-cyber-essentials": "Cyber Essentials",
  "nist-csf": "NIST CSF",
  "nist-sp-800-53": "NIST 800-53",
  "nist-sp-800-171": "NIST 800-171",
  cmmc: "CMMC",
  fedramp: "FedRAMP",
  "nist-ai-rmf": "NIST AI RMF",
  "hipaa-security-rule": "HIPAA",
  "ccpa-cpra": "CCPA/CPRA",
  "nydfs-500": "NYDFS 500",
  "ftc-safeguards": "FTC Safeguards",
  "pci-dss": "PCI DSS",
};

export type ConnectorFrameworkSummary = {
  key: string;
  framework: string;
  name: string;
  shortName: string;
  count: number;
};

export type ConnectorCoverageSummary = {
  testCount: number;
  frameworks: ConnectorFrameworkSummary[];
};

export function shortFrameworkName(framework: string, fallbackName: string): string {
  return SHORT_FRAMEWORK_NAMES[framework] ?? fallbackName;
}

export function testCountLabel(count: number): string {
  return count === 1 ? "1 test" : `${count} tests`;
}

/**
 * Counts a connector's automated tests and the unique active-framework requirements those tests
 * map to, deduplicated per framework pack so one requirement tested twice counts once.
 */
export function summarizeConnectorCoverage(connector: CoverageConnector): ConnectorCoverageSummary {
  const byFramework = new Map<string, { framework: string; name: string; identifiers: Set<string> }>();
  for (const test of connector.tests) {
    for (const requirement of test.requirements) {
      // A framework shipped in parts (SOC 2) counts once, its parts' requirements together.
      const group = frameworkGroup(requirement.framework, requirement.frameworkName);
      const key = `${group.key}/${requirement.edition}`;
      const existing = byFramework.get(key) ?? {
        framework: requirement.framework,
        name: group.name,
        identifiers: new Set<string>(),
      };
      existing.identifiers.add(requirement.identifier);
      byFramework.set(key, existing);
    }
  }
  const frameworks: ConnectorFrameworkSummary[] = [...byFramework.entries()].map(([key, group]) => ({
    key,
    framework: group.framework,
    name: group.name,
    shortName: shortFrameworkName(group.framework, group.name),
    count: group.identifiers.size,
  }));
  return {
    testCount: connector.tests.length,
    frameworks,
  };
}

/** Compact inline summary of active frameworks a connector maps to (e.g. `5 SOC 2 · 9 ISO 27001`). */
export function formatFrameworkSummary(frameworks: readonly ConnectorFrameworkSummary[], maxListed = 2): string {
  if (frameworks.length === 0) return "";
  const shown = frameworks.slice(0, maxListed).map((item) => `${item.count} ${item.shortName}`);
  const remaining = frameworks.length - shown.length;
  return remaining > 0 ? `${shown.join(" · ")} · +${remaining} more` : shown.join(" · ");
}

/** Accessible single-line summary used for button labels and narrow cells. */
export function coverageSummaryLabel(summary: ConnectorCoverageSummary, hasFrameworks: boolean): string {
  const tests = testCountLabel(summary.testCount);
  const frameworks = formatFrameworkSummary(summary.frameworks);
  if (frameworks) return `${tests}, ${frameworks}`;
  return hasFrameworks ? `${tests}, no mapped requirements` : tests;
}
