import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import StatementControlList from "../applicability-statements/StatementControlList";
import type { Statement } from "../applicability-statements/transport";
import { useStatementControls } from "../applicability-statements/useStatementControls";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ContentStack, InlineRow, PageFailure, RecordPages, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { pinnedStatementLabel, type TargetDispositionSummary } from "./helpers";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import { readAuditStatement } from "./transport";
import type { DispositionSelection } from "./types";
import { REGISTER_PAGE_SIZE } from "../shared/limits";

type Props = {
  access: WorkspaceAccess;
  engagementId: string;
  statement: Statement;
  disposition?: TargetDispositionSummary;
  headingLevel?: 2 | 3;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
  onAuthFailure: (failure?: ApiError) => void;
  onEngagementMissing: () => void;
};

function StatementReader({ access, engagementId, statement, onAuthFailure, onEngagementMissing, retry }: Props & { retry: () => void }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { id, title, createdAt, createdByMemberId, entryCount } = statement;
  const probedMissing = useRef(false);
  const read = useCallback((before: string | null, acceptedBefore: number, signal: AbortSignal) =>
    readAuditStatement(access, engagementId, { id, title, createdAt, createdByMemberId, entryCount }, before, acceptedBefore, signal),
  [access, engagementId, id, title, createdAt, createdByMemberId, entryCount]);
  const reject = useCallback((failure: unknown) => {
    if (isNotFoundError(failure)) {
      if (probedMissing.current) return;
      probedMissing.current = true;
      onEngagementMissing();
    } else {
      onAuthFailure(isAuthError(failure) ? failure : undefined);
    }
  }, [onAuthFailure, onEngagementMissing]);
  const controls = useStatementControls(read, reject);

  if (controls.status === "unavailable") {
    return (
      <PageFailure
        kind="refresh"
        announcement="alert"
        title={auditT("pinnedStatementUnavailable")}
        onRetry={retry}
      />
    );
  }
  return (
    <ContentStack as="section" aria-label={auditT("pinnedStatementDetails")}>
      {controls.page && <StatementControlList entries={controls.page.items} total={statement.entryCount} pageStart={controls.pageStart} />}
      {!controls.page && controls.status === "loading" && <RegionSkeleton label={auditT("loadingStatementControls")} rows={2} />}
      {!controls.page && controls.status === "error" && (
        <PageFailure kind="load" title={auditT("couldNotLoadStatementControls")} onRetry={controls.retry} />
      )}
      <RecordPages label={auditT("statementControlPages")} page={controls.pageNumber} hasMore={controls.hasMore}
        isDisabled={!controls.settled} onChange={controls.goTo}
        pageSize={REGISTER_PAGE_SIZE} itemCount={controls.page?.items.length ?? 0}
        failure={controls.page && controls.status === "error"
          ? { title: auditT("couldNotLoadMoreStatementControls"), onRetry: controls.retry }
          : undefined} />
    </ContentStack>
  );
}

export default function PinnedStatement(props: Props) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const { statement, disposition, headingLevel = 2, onOpenFeedback } = props;
  const target: DispositionSelection = { kind: "applicability_statement", statementId: statement.id };
  const label = pinnedStatementLabel(statement);

  const toggleButton = (
    <InlineRow>
      <Button
        label={open ? auditT("hidePinnedStatement") : auditT("viewPinnedStatement")}
        variant="secondary"
        aria-expanded={open}
        aria-controls={open ? "pinned-applicability-statement" : undefined}
        onClick={() => setOpen((visible) => !visible)}
      />
      {onOpenFeedback && (
        <MoreMenu
          label={auditT("reviewActionsForTitle", { title: statement.title })}
          alignment="end"
          items={[
            { label: auditT("recordDisposition"), onClick: () => onOpenFeedback(target, label, "disposition") },
            { label: auditT("openFollowUp"), onClick: () => onOpenFeedback(target, label, "follow_up") },
          ]}
        />
      )}
    </InlineRow>
  );

  return (
    <Region
      title={auditT("pinnedApplicabilityStatement")}
      headingId="pinned-applicability-statement-heading"
      level={headingLevel}
      actions={toggleButton}
    >
      <ContentStack>
        <TightStack>
          <Text as="p">{statement.title}</Text>
          <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label={auditT("recordedBy")} />
          {disposition && (
            <DispositionText
              disposition={disposition.disposition}
              reviewer={disposition.reviewerName}
            />
          )}
        </TightStack>
        {open && (
          <ContentStack id="pinned-applicability-statement">
            <StatementReader {...props} key={attempt} retry={() => setAttempt((value) => value + 1)} />
          </ContentStack>
        )}
      </ContentStack>
    </Region>
  );
}
