import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { viewForPath } from "../routes/paths";
import { ActionLink } from "../ui/layout/ActionLink";
import { TightStack } from "../ui/layout";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { COVERAGE_FORMS, coverageBesideResult } from "../ui/status/CoverageText";
import { isRoleRestricted } from "../workspace-session/selectors";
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
  if (!href || isRoleRestricted(access, "connectors")) return undefined;
  const view = viewForPath(href);
  return view && !isRoleRestricted(access, view) ? href : undefined;
}

export function isSourceGap(reason: HealthReason) {
  return reason !== "no_people_roster" && reason !== "setting_not_set" && reason !== "overlapping_settings";
}

/** Use the recorded read, never today's connection health, to qualify a result. */
export function ResultLimitation({ provider, reasons, detail, href, providerShown = false }: {
  provider: ConnectorProvider;
  reasons: HealthReason[];
  detail: string;
  href?: string;
  providerShown?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const label = providerDisplay[provider].label;
  const reason = reasons.length === 1 ? reasons[0] : undefined;
  const message = reason === "missing_permission"
    ? t(providerShown ? "connectors.permissionGap" : "connectors.permissionLimit", { provider: label })
    : reason === "source_unavailable"
      ? t(providerShown ? "connectors.sourceGap" : "connectors.unreachableResult", { provider: label })
      : reason === "rate_limit" ? t("connectors.rateLimitResult")
      : t(providerShown ? "connectors.readGap" : "connectors.limitedResult", { provider: label, detail });
  const canOpen = reasons.some((gap) => gap === "missing_permission" || gap === "source_unavailable")
    && !reasons.includes("rate_limit");
  return (
    <TightStack>
      <Text type="supporting" color="secondary">{message}</Text>
      {canOpen && href && <ActionLink isFlush href={href} label={providerDisplay[provider].setup.label} />}
    </TightStack>
  );
}
