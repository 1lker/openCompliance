import { connectorCount, connectorText } from "../connectors/connectorText";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { settingsMissing } from "./display";
import type { CoverageConnector } from "./transport";

const SHORT_FRAMEWORK_NAMES: Record<string, string> = {
  get "aicpa-soc2-security"() { return connectorText("connectors.soc2"); },
  get "aicpa-soc2-availability"() { return connectorText("connectors.soc2Availability"); },
  get "aicpa-soc2-confidentiality"() { return connectorText("connectors.soc2Confidentiality"); },
  get "aicpa-soc2-processing-integrity"() { return connectorText("connectors.soc2ProcessingIntegrity"); },
  get "aicpa-soc2-privacy"() { return connectorText("connectors.soc2Privacy"); },
  get "iso-iec-27001"() { return connectorText("connectors.iso27001"); },
  get "eu-gdpr"() { return connectorText("connectors.gdpr"); },
  get "uk-gdpr"() { return connectorText("connectors.ukGDPR"); },
  get "tr-kvkk"() { return connectorText("connectors.kvkk"); },
  get "tr-big-rehberi"() { return connectorText("connectors.bGRehberi"); },
  get "au-essential-eight"() { return connectorText("connectors.essentialEight"); },
  get "eu-nis2"() { return connectorText("connectors.nis2"); },
  get "eu-dora"() { return connectorText("connectors.dora"); },
  get "eu-ai-act"() { return connectorText("connectors.euAIAct"); },
  get "eu-cra"() { return connectorText("connectors.euCRA"); },
  get "uk-cyber-essentials"() { return connectorText("connectors.cyberEssentials"); },
  get "nist-csf"() { return connectorText("connectors.nistCSF"); },
  get "nist-sp-800-53"() { return connectorText("connectors.nist80053"); },
  get "nist-sp-800-171"() { return connectorText("connectors.nist800171"); },
  get cmmc() { return connectorText("connectors.cmmc"); },
  get fedramp() { return connectorText("connectors.fedramp"); },
  get "nist-ai-rmf"() { return connectorText("connectors.nistAIRMF"); },
  get "hipaa-security-rule"() { return connectorText("connectors.hipaa"); },
  get "ccpa-cpra"() { return connectorText("connectors.ccpaCPRA"); },
  get "nydfs-500"() { return connectorText("connectors.nydfs500"); },
  get "ftc-safeguards"() { return connectorText("connectors.ftcSafeguards"); },
  get "pci-dss"() { return connectorText("connectors.pciDSS"); },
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
  settingsMissing: boolean;
  frameworks: ConnectorFrameworkSummary[];
};

export function shortFrameworkName(framework: string, fallbackName: string): string {
  return SHORT_FRAMEWORK_NAMES[framework] ?? fallbackName;
}

export function testCountLabel(count: number): string {
  return connectorText("connectors.testsTotal", { count, number: connectorCount(count) });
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
    settingsMissing: settingsMissing(connector),
    frameworks,
  };
}

/** Compact inline summary of active frameworks a connector maps to (e.g. `5 SOC 2 · 9 ISO 27001`). */
export function formatFrameworkSummary(frameworks: readonly ConnectorFrameworkSummary[], maxListed = 2): string {
  if (frameworks.length === 0) return "";
  const shown = frameworks.slice(0, maxListed).map((item) => connectorText("connectors.frameworkCount", { number: connectorCount(item.count), name: item.shortName }));
  const remaining = frameworks.length - shown.length;
  return remaining > 0 ? connectorText("connectors.more", { frameworks: shown.join(" · "), remaining: connectorCount(remaining) }) : shown.join(" · ");
}

/** Accessible single-line summary used for button labels and narrow cells. */
export function coverageSummaryLabel(summary: ConnectorCoverageSummary, hasFrameworks: boolean): string {
  const tests = testCountLabel(summary.testCount);
  const frameworks = formatFrameworkSummary(summary.frameworks);
  if (frameworks) return connectorText("connectors.summary", { tests, frameworks });
  return hasFrameworks ? connectorText("connectors.noMappedRequirements", { tests }) : tests;
}
