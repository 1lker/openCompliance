import { Banner } from "@astryxdesign/core/Banner";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import type { EntraConnection, EntraEvidence, EntraPermission, EntraResult } from "./transport";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** The three reads a tenant can refuse, each with the permission that unlocks it. */
const GATED_FACTS = [
  { read: "eligibleAssignments", fact: "Eligible role assignments", permission: "RoleEligibilitySchedule.Read.Directory" },
  { read: "registrationDetails", fact: "Registration details", permission: "AuditLog.Read.All" },
  { read: "conditionalAccess", fact: "Conditional Access policies", permission: "Policy.Read.All" },
] as const satisfies readonly { read: keyof EntraEvidence; fact: string; permission: string }[];

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return "No account evaluated";
  return `${satisfied} of ${total} ${total === 1 ? "account" : "accounts"}`;
}

function ResultSummary({ result }: { result: EntraResult }) {
  const { evidence } = result;
  return (
    <Panel>
      <MetadataList columns="multi" label={{ position: "top" }}>
        <MetadataListItem label="Result"><CheckResultBadge result={result.result} /></MetadataListItem>
        <MetadataListItem label="Coverage">
          <CoverageText coverage={coverageKinds[result.coverage]}
            detail={result.coverageReasons.length > 0 ? reasonText(result.coverageReasons) : undefined} />
        </MetadataListItem>
        <MetadataListItem label="Checked"><DateText value={result.checkedAt} withTime /></MetadataListItem>
        {evidence && <MetadataListItem label="MFA capable">{partText(evidence.capability)}</MetadataListItem>}
        {evidence && <MetadataListItem label="MFA enforced">{partText(evidence.enforcement)}</MetadataListItem>}
        <MetadataListItem label="Evidence">
          <Link href={evidenceHref(result.checkId)} hasUnderline>Open check</Link>
        </MetadataListItem>
      </MetadataList>
    </Panel>
  );
}

/** A fact Microsoft refused or could not return in full is not observed; it is never a failure. */
function NotObserved({ evidence, permissions }: { evidence: EntraEvidence; permissions: EntraPermission[] }) {
  const banners: ReactNode[] = [];
  for (const { read, fact, permission } of GATED_FACTS) {
    const state = evidence[read];
    if (state === "read") continue;
    if (state === "unread") {
      banners.push(
        <Banner key={read} status="warning" title={`${fact} could not be read in full`}
          description="Microsoft Graph did not answer in full. Results that depend on it are insufficient evidence, not failures, and the next run reads it again." />,
      );
      continue;
    }
    const licence = permissions.find((item) => item.permission === permission)?.licence;
    banners.push(
      <Banner key={read} status="warning" title={`${fact} were not observed`}
        description={`Microsoft refused the read: the app registration lacks ${permission}${licence ? `, or the tenant lacks ${licence}` : ""}. Results that depend on it are insufficient evidence, not failures.`} />,
    );
  }
  return banners.length > 0 ? <VStack gap={2}>{banners}</VStack> : null;
}

/** The latest result of the Entra test with the outcome per selected account and the holders it leaves out. */
export default function EntraResultRegion({ connection, action }: {
  connection: EntraConnection;
  action: ReactNode;
}) {
  const { result } = connection;
  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  return (
    <Region
      title={connection.test.title}
      description="The latest result for the tenant, with the outcome for each selected account that holds a directory role. An account Microsoft could not read in full is insufficient evidence, not a pass."
      actions={action}
    >
      {result === null ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={running ? "The first run is in progress" : "No result yet"}
          description={running
            ? "The result appears here when the run finishes."
            : scheduleOn
              ? "The first scheduled run records a result for the tenant."
              : "Run now, or enable the schedule, to record a result for the tenant."}
        />
      ) : (
        <VStack gap={5}>
          <ResultSummary result={result} />
          {result.evidence && (
            <>
              <NotObserved evidence={result.evidence} permissions={connection.permissions} />
              <EntraAccounts accounts={result.evidence.accounts} lagHours={connection.registrationLagHours} />
              <EntraOtherHolders holders={result.evidence.otherHolders} />
            </>
          )}
        </VStack>
      )}
    </Region>
  );
}
