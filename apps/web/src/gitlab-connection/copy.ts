import { connectorText } from "../connectors/connectorText";

export type RunFailureCopy = {
  title: string;
  description: string;
};

/**
 * Plain-English titles and guidance for GitLab run failure tokens (`collection_catch_up.rs` and
 * `apps/api/crates/gitlab/`), so machine tokens such as `run_budget_reached` never appear raw.
 */
export const RUN_FAILURES: Record<string, RunFailureCopy> = {
  run_budget_reached: {
    get title() { return connectorText("providers.gitlab.gitlabCollectionReachedItsRunTimeLimit"); },
    get description() { return connectorText("providers.gitlab.theRunStoppedBeforeCatchingUpEveryWindow"); },
  },
  window_exceeds_interval: {
    get title() { return connectorText("providers.gitlab.theGitLabCollectionWindowCouldNotBeSplit"); },
    get description() { return connectorText("providers.gitlab.partOfTheCatchUpWindowExceededThe"); },
  },
  gitlab_rate_limited: {
    get title() { return connectorText("providers.gitlab.gitlabRateLimitedTheCollectionRun"); },
    get description() { return connectorText("providers.gitlab.theRunStoppedBeforeReadingEveryProjectWait"); },
  },
  gitlab_token_refused: {
    get title() { return connectorText("providers.gitlab.gitlabRefusedTheAccessToken"); },
    get description() { return connectorText("providers.gitlab.theTokenMayHaveExpiredOrBeenRevoked2"); },
  },
  gitlab_mr_window_incomplete: {
    get title() { return connectorText("providers.gitlab.theGitLabMergeRequestCollectionWasIncomplete"); },
    get description() { return connectorText("providers.gitlab.someMergeRequestEvidenceCouldNotBeRead"); },
  },
  authentication: {
    get title() { return connectorText("providers.gitlab.gitlabRefusedTheAccessToken"); },
    get description() { return connectorText("providers.gitlab.theTokenMayHaveExpiredOrBeenRevoked2"); },
  },
  scope_denied: {
    get title() { return connectorText("providers.gitlab.gitlabRefusedRequiredPermissions"); },
    get description() { return connectorText("providers.gitlab.ensureTheTokenGrantsReadApiAndHas"); },
  },
  project_unreachable: {
    get title() { return connectorText("providers.gitlab.aSelectedGitLabProjectCouldNotBeReached"); },
    get description() { return connectorText("providers.gitlab.confirmTheConfiguredTokenCanAccessEverySelected"); },
  },
  plan_unavailable: {
    get title() { return connectorText("providers.gitlab.gitlabApprovalRulesAreUnavailableOnThisPlan"); },
    get description() { return connectorText("providers.gitlab.approvalRuleEndpointsRequireGitLabPremiumOrUltimate"); },
  },
  rate_limited: {
    get title() { return connectorText("providers.gitlab.gitlabRateLimitedTheCollectionRun"); },
    get description() { return connectorText("providers.gitlab.theRunStoppedBeforeReadingEveryProjectWait"); },
  },
  pagination_gap: {
    get title() { return connectorText("providers.gitlab.gitlabPaginatedListingDidNotFinish"); },
    get description() { return connectorText("providers.gitlab.somePagesOfGitLabResultsCouldNotBe"); },
  },
  unavailable: {
    get title() { return connectorText("providers.gitlab.gitlabCouldNotBeReached"); },
    get description() { return connectorText("providers.gitlab.gitlabWasUnreachableOrTLSVerificationFailedCheck"); },
  },
  invalid_response: {
    get title() { return connectorText("providers.gitlab.gitlabReturnedAnUnreadableResponse"); },
    get description() { return connectorText("providers.gitlab.theResponseFromGitLabCouldNotBeParsed"); },
  },
  response_too_large: {
    get title() { return connectorText("providers.gitlab.gitlabResponseExceededTheDeploymentSizeLimit"); },
    get description() { return connectorText("providers.common.theResponseWasLargerThanTheDeploymentAllows"); },
  },
};

const MACHINE_TOKEN_PATTERN = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;

const DEFAULT_RUN_FAILURE: RunFailureCopy = {
  get title() { return connectorText("providers.gitlab.theLatestGitLabRunFailed"); },
  get description() { return connectorText("providers.gitlab.collectionDidNotCompleteCheckWorkspaceSettingsAnd"); },
};

/** Translates a `latestRun.failure` value into plain-English banner copy. */
export function runFailureDetails(failure: string | null | undefined): RunFailureCopy | null {
  if (!failure) return null;
  const trimmed = failure.trim();
  if (trimmed.length === 0) return null;
  const known = RUN_FAILURES[trimmed];
  if (known) return known;
  if (MACHINE_TOKEN_PATTERN.test(trimmed)) return DEFAULT_RUN_FAILURE;
  const sentence = trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  return {
    title: DEFAULT_RUN_FAILURE.title,
    description: sentence.endsWith(".") ? sentence : `${sentence}.`,
  };
}

/** Plain-English error toast copy for a non-null `summary.failure` returned by a manual run. */
export function runFailureToast(failure: string): string {
  const trimmed = failure.trim();
  const details = runFailureDetails(trimmed);
  if (!details) return DEFAULT_RUN_FAILURE.description;
  if (RUN_FAILURES[trimmed] || MACHINE_TOKEN_PATTERN.test(trimmed)) {
    return `${details.title}. ${details.description}`;
  }
  return details.description;
}
