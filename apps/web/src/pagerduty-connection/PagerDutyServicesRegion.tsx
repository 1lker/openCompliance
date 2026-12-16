import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { EmptyState, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  SERVICE_ONCALL_COVERAGE_RULE_ID,
  type PagerdutyConnection,
  type PagerdutyServiceCoverageRow,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

function notEvaluatedReason(connection: PagerdutyConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.pagerduty.noRunYetReconnectPagerDutyToInspectServices")
      : connectorText("providers.pagerduty.noRunYetChooseRunNowToList");
  }
  if (run.failure !== null) {
    switch (run.failure) {
      case "rate_limited":
        return connectorText("providers.pagerduty.pagerdutyRateLimitedTokenIssuanceSoServicesWere");
      case "token_unavailable":
        return connectorText("providers.pagerduty.pagerdutyCouldNotBeReachedSoServicesWere");
      case "secret_unreadable":
      case "token_refused":
        return connectorText("providers.pagerduty.theLatestRunCouldNotAuthenticateWithPagerDuty2");
    }
  }
  const reasons = run.serviceCoverage.coverageReasons;
  if (reasons.includes("missing_permission")) {
    return connectorText("providers.pagerduty.pagerdutyRefusedARequiredReadScopeForServices");
  }
  if (reasons.includes("rate_limit")) {
    return connectorText("providers.pagerduty.pagerdutyRateLimitedTheServiceOrOnCall");
  }
  if (reasons.includes("pagination_gap")) {
    return connectorText("providers.pagerduty.theServiceOrOnCallListingEndedBefore");
  }
  return connectorText("providers.pagerduty.theLatestRunDidNotReadPagerDutyServices");
}

function serviceStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "warning":
      return connectorText("providers.pagerduty.warning");
    case "critical":
      return connectorText("providers.pagerduty.critical");
    case "maintenance":
      return connectorText("providers.pagerduty.inMaintenance");
    case "disabled":
      return connectorText("providers.common.disabled");
    default: {
      const cleaned = status.replace(/_/g, " ").trim();
      return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : status;
    }
  }
}

function ServicesTable({ services }: { services: readonly PagerdutyServiceCoverageRow[] }) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<PagerdutyServiceCoverageRow>[] = [{
    key: "service",
    header: t("providers.pagerduty.service"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={row.serviceName} /></Text>
        {row.serviceStatus && row.serviceStatus.toLowerCase() !== "active" && (
          <Text type="supporting" color="secondary">{serviceStatusLabel(row.serviceStatus)}</Text>
        )}
        <InlineFacts
          items={[
            row.escalationPolicyName ?? t("providers.pagerduty.noEscalationPolicy"),
            row.scheduleName ?? t("providers.pagerduty.noSchedule"),
            row.currentResponderName ?? t("providers.pagerduty.noActiveResponder"),
          ]}
        />
        <LifecycleText kind="pagerduty_service" state={row.status} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<PagerdutyServiceCoverageRow>[] = [
    {
      key: "service",
      header: t("providers.pagerduty.service"),
      width: proportional(1.4, { minWidth: 150 }),
      renderCell: (row) => (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={row.serviceName} /></Text>
          {row.serviceStatus && row.serviceStatus.toLowerCase() !== "active" && (
            <Text type="supporting" color="secondary">{serviceStatusLabel(row.serviceStatus)}</Text>
          )}
        </TightStack>
      ),
    },
    {
      key: "escalationPolicy",
      header: t("providers.pagerduty.escalationPolicy"),
      width: proportional(1.1, { minWidth: 120 }),
      renderCell: (row) => (
        row.escalationPolicyName
          ? <Text><BreakAtSeparators value={row.escalationPolicyName} /></Text>
          : <Text color="secondary">{t("providers.common.none")}</Text>
      ),
    },
    {
      key: "schedule",
      header: t("providers.common.schedule"),
      width: proportional(1.1, { minWidth: 120 }),
      renderCell: (row) => (
        row.scheduleName
          ? <Text><BreakAtSeparators value={row.scheduleName} /></Text>
          : <Text color="secondary">{t("providers.common.none")}</Text>
      ),
    },
    {
      key: "responder",
      header: t("providers.pagerduty.currentResponder"),
      width: proportional(1.0, { minWidth: 110 }),
      renderCell: (row) => (
        row.currentResponderName
          ? <Text>{row.currentResponderName}</Text>
          : <Text color="secondary">{t("providers.common.none")}</Text>
      ),
    },
    {
      key: "coverage",
      header: t("providers.pagerduty.coverage"),
      width: pixel(204),
      renderCell: (row) => <LifecycleText kind="pagerduty_service" state={row.status} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("providers.pagerduty.pagerdutyServices")}
      data={services}
      idKey="serviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Per-service on-call coverage from the latest completed PagerDuty run:
 * escalation policy, on-call schedule, current responder, and coverage status.
 */
export default function PagerDutyServicesRegion({ connection }: { connection: PagerdutyConnection }) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.latestRun;
  const completed = run && run.failure === null && run.serviceCoverage.coverage === "complete"
    ? run.serviceCoverage
    : null;
  const meta = completed
    ? t("providers.pagerduty.ofCovered", { v0: formatCount(completed.coveredServices), v1: formatCount(completed.enabledServices) })
    : undefined;

  return (
    <Region
      title={t("providers.pagerduty.servicesAndOnCallCoverage")}
      meta={meta}
      description={t("providers.pagerduty.enabledPagerDutyServicesCheckedForAnEscalationPolicy")}
      actions={<ActionLink href={testHref(SERVICE_ONCALL_COVERAGE_RULE_ID)} label={t("providers.pagerduty.testDetails")} />}
    >
      {!completed ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : completed.services.length > 0 ? (
        <ServicesTable services={completed.services} />
      ) : (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("providers.pagerduty.theConnectedPagerDutyAccountReportedZeroEnabledServices")}
        >
          {t("providers.pagerduty.noEnabledPagerDutyServices")}
        </EmptyState>
      )}
    </Region>
  );
}
