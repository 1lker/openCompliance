/**
 * What the count on Connector coverage counts, in the words every place that shows it uses: the
 * Frameworks section, its narrow layout and each connector's panel.
 */

/** The third count of a framework: requirements with a test whose latest run read its whole scope. */
export const COMPLETE_RUN_COUNT_LABEL = "With a complete test run";

/** The rule behind that count, the section's first sentence. */
export const COUNTING_RULE =
  `"${COMPLETE_RUN_COUNT_LABEL}" counts requirements whose connected test read its whole scope on its latest run.`;

/** A test the count includes, as the connector's panel says it. */
export const COUNTED_TEST = `Counts toward "${COMPLETE_RUN_COUNT_LABEL}": its latest run read its whole scope.`;

/** What a framework or a requirement shows when no test maps to it directly. */
export const NO_AUTOMATED_TEST = "No automated test yet";
