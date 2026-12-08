import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import StatementControlList from "../applicability-statements/StatementControlList";
import type { Statement } from "../applicability-statements/transport";
import { useStatementControls } from "../applicability-statements/useStatementControls";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ContentStack, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { readAuditStatement } from "./transport";

type Props = {
  access: WorkspaceAccess;
  engagementId: string;
  statement: Statement;
  headingLevel?: 2 | 3;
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
      <Banner status="warning" role="alert" title="Pinned statement unavailable"
        endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />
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
  const { statement, headingLevel = 2 } = props;

  const toggleButton = (
    <Button
      label={open ? "Hide pinned statement" : "View pinned statement"}
      variant="secondary"
      aria-expanded={open}
      aria-controls={open ? "pinned-applicability-statement" : undefined}
      onClick={() => setOpen((visible) => !visible)}
    />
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
