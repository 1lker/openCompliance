import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { ActionRegion, type ActionWidth } from "./ActionRegion";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";

const coverageKinds: Record<EntraResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function partText({ satisfied, total }: EntraEvidence["capability"]) {
  if (total === 0) return "No account evaluated";
  return `${satisfied} of ${total} ${total === 1 ? "account" : "accounts"}`;
}

function ResultSummary({ result }: { result: EntraResult }) {
  const { evidence } = result;
  return (
    <Panel>
      <MetadataList orientation="horizontal">
        <MetadataListItem label="Result"><CheckResultBadge result={result.result} /></MetadataListItem>
        <MetadataListItem label="Coverage">
          <CoverageText coverage={coverageKinds[result.coverage]}
            detail={result.coverageReasons.length > 0 ? reasonText(result.coverageReasons) : undefined} />
        </MetadataListItem>
        {evidence && <MetadataListItem label="MFA capable">{partText(evidence.capability)}</MetadataListItem>}
        {evidence && <MetadataListItem label="MFA enforced">{partText(evidence.enforcement)}</MetadataListItem>}
        <MetadataListItem label="Checked"><DateText value={result.checkedAt} withTime /></MetadataListItem>
      </MetadataList>
    </Panel>
  );
}

/** The latest result of the Entra test with the outcome per selected account and the holders it leaves out. */
export default function EntraResultRegion({ connection, action }: {
  connection: EntraConnection;
  /** The run button, given the width it takes. */
  action: (width: ActionWidth) => ReactNode;
}) {
  const { result } = connection;
  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  return (
    <ActionRegion
      title={connection.test.title}
      description="The latest result for the tenant, with the outcome for each selected account that holds a directory role. An account Microsoft could not read in full is insufficient evidence, not a pass."
      actions={(width) => (
        <>
          {result && <Button label="Open check" variant="secondary" width={width} href={evidenceHref(result.checkId)} />}
          {action(width)}
        </>
      )}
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
              <EntraAccounts accounts={result.evidence.accounts} lagHours={connection.registrationLagHours} />
              <EntraOtherHolders holders={result.evidence.otherHolders} />
            </>
          )}
        </VStack>
      )}
    </ActionRegion>
  );
}
