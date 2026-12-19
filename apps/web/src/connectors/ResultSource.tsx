import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { viewForPath } from "../routes/paths";
import { ActionLink } from "../ui/layout/ActionLink";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { COVERAGE_FORMS, coverageBesideResult } from "../ui/status/CoverageText";
import { lacksViewCapability, meets } from "../workspace-session/capabilities";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider, HealthReason } from "./transport";

/** A coverage qualifier is supporting text, never a second outcome. */
export function ResultWithCoverage({ result, partial }: { result: CheckResult; partial: boolean }) {
  return (
    <>
      <CheckResultBadge result={result} />
      {partial && coverageBesideResult(result, "partial") && (
        <Text type="supporting" color="secondary">{COVERAGE_FORMS.partial.label}</Text>
      )}
    </>
  );
}

export function connectorFixHref(access: WorkspaceAccess, provider: ConnectorProvider) {
  const { href } = providerDisplay[provider].setup;
  if (!href || !meets(access, "any_internal_member")) return undefined;
  const view = viewForPath(href);
  return view && !lacksViewCapability(access, view) ? href : undefined;
}

/** The optional destination is separate from the recorded reason and existing settings actions. */
export function SourceAction({ provider, reasons, href }: {
  provider: ConnectorProvider;
  reasons: HealthReason[];
  href?: string;
}) {
  if (!href || reasons.includes("rate_limit")
    || !reasons.some((reason) => reason === "missing_permission" || reason === "source_unavailable")) return null;
  return <ActionLink isFlush href={href} label={providerDisplay[provider].setup.label} />;
}
