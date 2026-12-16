import { createElement } from "react";
import { useTranslation } from "react-i18next";
import { connectorText } from "../connectors/connectorText";

/**
 * What the count on Connector coverage counts, in the words every place that shows it uses: the
 * Frameworks section, its narrow layout and each connector's panel.
 */

/** The third count of a framework: requirements with a test whose latest run read its whole scope. */
export const completeRunCountLabel = () => connectorText("connectors.withACompleteTestRun");

/** Requirements with an automated test that has no such run: not connected, not run yet, or part of its scope unread. */
export const incompleteRunCountLabel = () => connectorText("connectors.automatedRunIncomplete");

/** Requirements no automated test maps to directly. */
export const manualOnlyCountLabel = () => connectorText("connectors.manualEvidenceOnly");

/** The rule behind that count, the section's first sentence. */
export const countingRule = () => connectorText("connectors.countsRequirementsWhoseConnectedTestReadIts", { label: completeRunCountLabel() });

/** A test the count includes, as the connector's panel says it. */
export const countedTest = () => connectorText("connectors.countsTowardItsLatestRunReadIts", { label: completeRunCountLabel() });

/** What a framework or a requirement shows when no test maps to it directly. */
export const noAutomatedTest = () => connectorText("connectors.noAutomatedTestYet");

// RequirementConnectors renders this as a child. Subscribe here so an open panel follows language changes.
function NoAutomatedTestLabel() {
  const { t } = useTranslation("evidence-connectors");
  return t("connectors.noAutomatedTestYet");
}

export const NO_AUTOMATED_TEST = createElement(NoAutomatedTestLabel);
