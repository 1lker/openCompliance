import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import StatementControlList from "../applicability-statements/StatementControlList";
import type { Statement } from "../applicability-statements/transport";
import { useStatementControls } from "../applicability-statements/useStatementControls";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { isAuthError, isNotFoundError } from "./helpers";
import { readAuditStatement } from "./transport";

type Props = {
  access: WorkspaceAccess;
  engagementId: string;
  statement: Statement;
  onAuthFailure: (failure?: ApiError) => void;
  onEngagementMissing: () => void;
};

function StatementReader({ access, engagementId, statement, onAuthFailure, onEngagementMissing, retry }: Props & { retry: () => void }) {
  const { id, title, createdAt, createdByMemberId, entryCount } = statement;
  const read = useCallback((before: string | null, acceptedBefore: number, signal: AbortSignal) =>
    readAuditStatement(access, engagementId, { id, title, createdAt, createdByMemberId, entryCount }, before, acceptedBefore, signal),
  [access, engagementId, id, title, createdAt, createdByMemberId, entryCount]);
  const reject = useCallback((failure: unknown) => {
    if (isNotFoundError(failure)) onEngagementMissing();
    else onAuthFailure(isAuthError(failure) ? failure : undefined);
  }, [onAuthFailure, onEngagementMissing]);
  const controls = useStatementControls(read, reject);
  const cursor = controls.page?.nextBefore ?? null;

  if (controls.status === "unavailable") {
    return (
      <Banner status="warning" role="alert" title="Pinned statement unavailable"
        endContent={<Button label="Retry pinned statement" variant="secondary" onClick={retry} />} />
    );
  }
  return (
    <VStack as="section" aria-label="Pinned statement details" gap={3}>
      {controls.page && <StatementControlList entries={controls.page.items} total={statement.entryCount} />}
      <ScopePageActions label="statement controls" status={controls.status} hasOlder={cursor !== null}
        load={() => void controls.load(cursor)} />
    </VStack>
  );
}

export default function PinnedStatement(props: Props) {
  const [open, setOpen] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const probedMissing = useRef(false);
  const { statement, onEngagementMissing } = props;
  const refreshOnce = useCallback(() => {
    if (probedMissing.current) return;
    probedMissing.current = true;
    onEngagementMissing();
  }, [onEngagementMissing]);

  return (
    <VStack as="section" aria-labelledby="pinned-applicability-statement-heading" gap={2}>
      <Heading id="pinned-applicability-statement-heading" level={3}>Pinned applicability statement</Heading>
      <Text as="p" weight="semibold">{statement.title}</Text>
      <ScopeRecordTime member={statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
      <VStack hAlign="start">
        <Button label={open ? "Hide pinned statement" : "View pinned statement"} variant="secondary"
          aria-expanded={open} aria-controls={open ? "pinned-applicability-statement" : undefined}
          className="engagements-touch-action" onClick={() => {
            if (!open) probedMissing.current = false;
            setOpen((visible) => !visible);
          }} />
      </VStack>
      {open && (
        <VStack id="pinned-applicability-statement">
          <StatementReader {...props} key={attempt} onEngagementMissing={refreshOnce} retry={() => setAttempt((value) => value + 1)} />
        </VStack>
      )}
    </VStack>
  );
}
