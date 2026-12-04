import { expect, test } from "@playwright/test";
import { UNRECORDED_LOGIN_LABEL, observationDetail } from "../src/evidence/observationDetail";

const commit = "a".repeat(40);

test("a review recorded before logins were stored reads in words, never by account or review number", () => {
  expect(observationDetail(`GitHub records review #3 by actor #2 as approved. Reviewed commit ${commit}.`))
    .toBe(`GitHub records a review by ${UNRECORDED_LOGIN_LABEL} as approved. Reviewed commit ${commit}.`);
  expect(observationDetail("The example records review #12 by actor #2 as changes_requested."))
    .toBe(`The example records a review by ${UNRECORDED_LOGIN_LABEL} as changes_requested.`);
});

test("a sentence that already names its reviewer, or says something else, is shown as recorded", () => {
  for (const detail of [
    `GitHub records a review by octocat as approved. Reviewed commit ${commit}.`,
    `GitHub records a review by ${UNRECORDED_LOGIN_LABEL} as approved.`,
    "GitHub records that the author merged the pull request at 2026-01-15T12:00:00Z.",
    "The imported snapshot did not contain any independent review records.",
  ]) expect(observationDetail(detail)).toBe(detail);
});
