import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import StatementControlList from "../applicability-statements/StatementControlList";
import type { Statement } from "../applicability-statements/transport";
import { useStatementControls } from "../applicability-statements/useStatementControls";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ContentStack, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import { pinnedStatementLabel, type TargetDispositionSummary } from "./helpers";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import { readAuditStatement } from "./transport";
import type { DispositionSelection } from "./types";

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
  const cursor = controls.page?.nextBefore ?? null;

  if (controls.status === "unavailable") {
    return (
      <PageFailure
        kind="refresh"
        announcement="alert"
        title="Pinned statement unavailable"
        onRetry={retry}
      />
    );
  }
  return (
    <ContentStack as="section" aria-label="Pinned statement details">
      {controls.page && <StatementControlList entries={controls.page.items} total={statement.entryCount} />}
      <ScopePageActions label="statement controls" status={controls.status} hasOlder={cursor !== null}
        load={() => void controls.load(cursor)} />
    </ContentStack>
  );
}

export default function PinnedStatement(props: Props) {
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const { statement, disposition, headingLevel = 2, onOpenFeedback } = props;
  const target: DispositionSelection = { kind: "applicability_statement", statementId: statement.id };
  const label = pinnedStatementLabel(statement);

  const toggleButton = (
    <InlineRow>
      <Button
        label={open ? "Hide pinned statement" : "View pinned statement"}
        variant="secondary"
        aria-expanded={open}
        aria-controls={open ? "pinned-applicability-statement" : undefined}
        onClick={() => setOpen((visible) => !visible)}
      />
      {onOpenFeedback && (
        <MoreMenu
          label={`Review actions for ${statement.title}`}
          alignment="end"
          items={[
            { label: "Record disposition", onClick: () => onOpenFeedback(target, label, "disposition") },
            { label: "Open follow-up", onClick: () => onOpenFeedback(target, label, "follow_up") },
          ]}
        />
      )}
    </InlineRow>
  );

  return (
    <Region
      title="Pinned applicability statement"
      headingId="pinned-applicability-statement-heading"
      level={headingLevel}
      actions={toggleButton}
    >
      <ContentStack>
        <TightStack>
          <Text as="p">{statement.title}</Text>
          <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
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
