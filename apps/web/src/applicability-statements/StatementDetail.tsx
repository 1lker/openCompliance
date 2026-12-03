import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import StatementExportAction from "./StatementExportAction";
import { applicabilityLabels, implementationLabels, listStatementControls, type Statement } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

export default function StatementDetail({ access, statement, onAccessError }: {
  access: WorkspaceAccess; statement: Statement; onAccessError: (failure: unknown) => void;
}) {
  const countsByCursor = useRef(new Map<string, number>());
  const read = useCallback(async (before: string | null, signal: AbortSignal) => {
    const acceptedBefore = before === null ? 0 : countsByCursor.current.get(before);
    if (acceptedBefore === undefined) throw new ControlScopeError();
    const page = await listStatementControls(access, statement, before, acceptedBefore, signal);
    if (!signal.aborted && page.nextBefore !== null) {
      countsByCursor.current.set(page.nextBefore, acceptedBefore + page.items.length);
    }
    return page;
  }, [access, statement]);
  const controls = useScopeRecords(read, onAccessError);
  const heading = useRef<HTMLHeadingElement>(null);
  const cursor = controls.page?.nextBefore ?? null;
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  return (
    <VStack as="section" aria-label="Statement details" gap={3}>
      <Heading level={2} ref={heading} tabIndex={-1}>{statement.title}</Heading>
      <ScopeRecordTime member={statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
      {controls.page && (
        <>
          <StatementExportAction access={access} statement={statement} entries={controls.page.items} onAccessError={onAccessError} />
          <Text as="p" type="supporting">Showing {controls.page.items.length} of {statement.entryCount} controls</Text>
        </>
      )}
      {!!controls.page?.items.length && (
        <List aria-label="Statement controls" hasDividers>
          {controls.page.items.map((entry) => (
            <ListItem key={entry.controlId} label={<Text weight="semibold">{entry.controlTitle}</Text>} description={(
              <VStack gap={2}>
                <Text type="supporting">Control <Code>{entry.controlId}</Code> · Control revision {entry.controlRevision}</Text>
                <MetadataList label={{ position: "top" }}>
                  <MetadataListItem label="Scope"><Text style={plainText}>{entry.controlScope}</Text></MetadataListItem>
                  <MetadataListItem label="Source applicability">{applicabilityLabels[entry.applicability]}</MetadataListItem>
                  {entry.controlApplicabilityRationale && (
                    <MetadataListItem label="Control rationale"><Text style={plainText}>{entry.controlApplicabilityRationale}</Text></MetadataListItem>
                  )}
                  {entry.rationale && (
                    <MetadataListItem label="Statement rationale"><Text style={plainText}>{entry.rationale}</Text></MetadataListItem>
                  )}
                  <MetadataListItem label="Implementation status">
                    {entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}
                  </MetadataListItem>
                </MetadataList>
              </VStack>
            )} />
          ))}
        </List>
      )}
      <ScopePageActions label="statement controls" status={controls.status} hasOlder={cursor !== null}
        load={() => void controls.load(cursor)} />
    </VStack>
  );
}
