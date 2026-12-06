import { Heading } from "@astryxdesign/core/Heading";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import StatementControlList from "./StatementControlList";
import StatementExportAction from "./StatementExportAction";
import { listStatementControls, type Statement } from "./transport";
import { useStatementControls } from "./useStatementControls";
import { useRecordTitle } from "../ui/documentTitle";

export default function StatementDetail({ access, statement, onAccessError }: {
  access: WorkspaceAccess; statement: Statement; onAccessError: (failure: unknown) => void;
}) {
  const read = useCallback((before: string | null, acceptedBefore: number, signal: AbortSignal) =>
    listStatementControls(access, statement, before, acceptedBefore, signal), [access, statement]);
  const controls = useStatementControls(read, onAccessError);
  const heading = useRef<HTMLHeadingElement>(null);
  const cursor = controls.page?.nextBefore ?? null;
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  useRecordTitle(statement.title);

  return (
    <VStack as="section" aria-label="Statement details" gap={3}>
      <Heading level={2} ref={heading} tabIndex={-1}>{statement.title}</Heading>
      <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
      {controls.page && (
        <>
          <StatementExportAction access={access} statement={statement} entries={controls.page.items} onAccessError={onAccessError} />
          <StatementControlList entries={controls.page.items} total={statement.entryCount} />
        </>
      )}
      <ScopePageActions label="statement controls" status={controls.status} hasOlder={cursor !== null}
        load={() => void controls.load(cursor)} />
    </VStack>
  );
}
