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
    title: "GitLab collection reached its run time limit",
    description: "The run stopped before catching up every window and will continue on the next run.",
  },
  window_exceeds_interval: {
    title: "The GitLab collection window could not be split further",
    description: "Part of the catch-up window exceeded the collection limit. Run again to continue catching up.",
  },
  gitlab_rate_limited: {
    title: "GitLab rate limited the collection run",
    description: "The run stopped before reading every project. Wait briefly, then run again.",
  },
  gitlab_token_refused: {
    title: "GitLab refused the access token",
    description: "The token may have expired or been revoked. Have the server administrator update the GitLab token file, verify the connection, and run again.",
  },
  gitlab_mr_window_incomplete: {
    title: "The GitLab merge request collection was incomplete",
    description: "Some merge request evidence could not be read. Check project access and run again.",
  },
  authentication: {
    title: "GitLab refused the access token",
    description: "The token may have expired or been revoked. Have the server administrator update the GitLab token file, verify the connection, and run again.",
  },
  scope_denied: {
    title: "GitLab refused required permissions",
    description: "Ensure the token grants read_api and has the project access needed for protected branches and approval rules, then run again.",
  },
  project_unreachable: {
    title: "A selected GitLab project could not be reached",
    description: "Confirm the configured token can access every selected project, then run again.",
  },
  plan_unavailable: {
    title: "GitLab approval rules are unavailable on this plan",
    description: "Approval rule endpoints require GitLab Premium or Ultimate. Other checks keep their results.",
  },
  rate_limited: {
    title: "GitLab rate limited the collection run",
    description: "The run stopped before reading every project. Wait briefly, then run again.",
  },
  pagination_gap: {
    title: "GitLab paginated listing did not finish",
    description: "Some pages of GitLab results could not be read reliably. Run again to retry.",
  },
  unavailable: {
    title: "GitLab could not be reached",
    description: "GitLab was unreachable or TLS verification failed. Check the instance URL and private CA bundle, then run again.",
  },
  invalid_response: {
    title: "GitLab returned an unreadable response",
    description: "The response from GitLab could not be parsed. Run again to retry.",
  },
  response_too_large: {
    title: "GitLab response exceeded the deployment size limit",
    description: "The provider response was larger than the deployment allows.",
  },
};

const MACHINE_TOKEN_PATTERN = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;

const DEFAULT_RUN_FAILURE: RunFailureCopy = {
  title: "The latest GitLab run failed",
  description: "Collection did not complete. Check Setup check and run again.",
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
