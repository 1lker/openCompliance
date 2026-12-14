import { EmptyState } from "@astryxdesign/core/EmptyState";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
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
      ? "No run yet. Reconnect PagerDuty to inspect services and active on-call coverage."
      : "No run yet. Choose Run now to list PagerDuty services, escalation policies, schedules and current responders.";
  }
  if (run.failure !== null) {
    switch (run.failure) {
      case "rate_limited":
        return "PagerDuty rate-limited token issuance, so services were not evaluated.";
      case "token_unavailable":
        return "PagerDuty could not be reached, so services were not evaluated.";
      case "secret_unreadable":
      case "token_refused":
        return "The latest run could not authenticate with PagerDuty, so services were not evaluated.";
    }
  }
  const reasons = run.serviceCoverage.coverageReasons;
  if (reasons.includes("missing_permission")) {
    return "PagerDuty refused a required read scope for services or on-call schedules, so coverage was not evaluated.";
  }
  if (reasons.includes("rate_limit")) {
    return "PagerDuty rate-limited the service or on-call listing, so coverage was not evaluated.";
  }
  if (reasons.includes("pagination_gap")) {
    return "The service or on-call listing ended before all pages were read, so coverage was not evaluated.";
  }
  return "The latest run did not read PagerDuty services and on-call coverage in full.";
}

function serviceStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "warning":
      return "Warning";
    case "critical":
      return "Critical";
    case "maintenance":
      return "In maintenance";
    case "disabled":
      return "Disabled";
    default: {
      const cleaned = status.replace(/_/g, " ").trim();
      return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : status;
    }
  }
}

function ServicesTable({ services }: { services: readonly PagerdutyServiceCoverageRow[] }) {
  const narrowColumns: TableColumn<PagerdutyServiceCoverageRow>[] = [{
    key: "service",
    header: "Service",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={row.serviceName} /></Text>
        {row.serviceStatus && row.serviceStatus.toLowerCase() !== "active" && (
          <Text type="supporting" color="secondary">{serviceStatusLabel(row.serviceStatus)}</Text>
        )}
        <InlineFacts
          items={[
            row.escalationPolicyName ?? "No escalation policy",
            row.scheduleName ?? "No schedule",
            row.currentResponderName ?? "No active responder",
          ]}
        />
        <LifecycleText kind="pagerduty_service" state={row.status} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<PagerdutyServiceCoverageRow>[] = [
    {
      key: "service",
      header: "Service",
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
      header: "Escalation policy",
      width: proportional(1.1, { minWidth: 120 }),
      renderCell: (row) => (
        row.escalationPolicyName
          ? <Text><BreakAtSeparators value={row.escalationPolicyName} /></Text>
          : <Text color="secondary">None</Text>
      ),
    },
    {
      key: "schedule",
      header: "Schedule",
      width: proportional(1.1, { minWidth: 120 }),
      renderCell: (row) => (
        row.scheduleName
          ? <Text><BreakAtSeparators value={row.scheduleName} /></Text>
          : <Text color="secondary">None</Text>
      ),
    },
    {
      key: "responder",
      header: "Current responder",
      width: proportional(1.0, { minWidth: 110 }),
      renderCell: (row) => (
        row.currentResponderName
          ? <Text>{row.currentResponderName}</Text>
          : <Text color="secondary">None</Text>
      ),
    },
    {
      key: "coverage",
      header: "Coverage",
      width: pixel(204),
      renderCell: (row) => <LifecycleText kind="pagerduty_service" state={row.status} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="PagerDuty services"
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
  const run = connection.latestRun;
  const completed = run && run.failure === null && run.serviceCoverage.coverage === "complete"
    ? run.serviceCoverage
    : null;
  const meta = completed
    ? `${completed.coveredServices} of ${completed.enabledServices} covered`
    : undefined;

  return (
    <Region
      title="Services and on-call coverage"
      meta={meta}
      description="Enabled PagerDuty services checked for an escalation policy, an active on-call schedule and a responder currently on call."
      actions={<ActionLink href={testHref(SERVICE_ONCALL_COVERAGE_RULE_ID)} label="Test details" />}
    >
      {!completed ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : completed.services.length > 0 ? (
        <ServicesTable services={completed.services} />
      ) : (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No enabled PagerDuty services"
          description="The connected PagerDuty account reported zero enabled services in the latest run, so service on-call coverage recorded insufficient evidence."
        />
      )}
    </Region>
  );
}
