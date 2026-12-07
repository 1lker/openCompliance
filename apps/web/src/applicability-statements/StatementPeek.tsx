import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Facts, InlineFact, InlineFacts, Rows } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { useStatementDetail } from "./queries";
import { statementPageHref } from "./route";
import StatementExportAction from "./StatementExportAction";
import { applicabilityLabels, implementationLabels, type Statement } from "./transport";

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

/**
 * Heavy-record peek for an applicability statement (DESIGN.md 1.2 & 1.3), built on the shared `InfoDrawer`.
 * Summarizes the statement's facts and first controls, with `Open full record` and `Export statement` in the footer.
 */
export default function StatementPeek({
  access, statementId, initialStatement, onClose, onOpenRecord, onAccessChange, onScopeError,
}: {
  access: WorkspaceAccess;
  statementId: string;
  initialStatement?: Statement;
  onClose: () => void;
  onOpenRecord: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const detail = useStatementDetail(access, statementId, onAccessChange, initialStatement);
  const statement = detail.statement;
  const entries = detail.data?.items;

  function handleOpenRecord(event: MouseEvent, id: string) {
    if (!isPlainLeftClick(event)) return;
    event.preventDefault();
    onOpenRecord(id);
  }

  function handleExportAccessError(failure: unknown) {
    detail.rejectScope(failure);
    onScopeError(failure);
  }

  return (
    <InfoDrawer
      title={statement?.title ?? "Applicability statement"}
      subtitle="Applicability statement"
      isOpen
      onClose={onClose}
      footer={statement && !detail.notFound && !detail.unavailable ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={statementPageHref(statement.id)}
            onClick={(event) => handleOpenRecord(event, statement.id)}
          />
          {entries && (
            <StatementExportAction
              access={access}
              statement={statement}
              entries={detail.knownEntries}
              onAccessError={handleExportAccessError}
            />
          )}
        </>
      ) : undefined}
    >
      {detail.notFound ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Statement not found"
          description="It may not exist in this workspace."
        />
      ) : detail.unavailable ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Statement unavailable"
          description="Recheck access to reload this statement."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      ) : detail.loading && !statement ? (
        <PeekSkeleton label="Loading statement" />
      ) : detail.failure && !statement ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load this statement."
          endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
        />
      ) : statement ? (
        <>
          <Facts placement="peek">
            <MetadataListItem label="Recorded by">
              {statement.createdBy
                ? <Person person={statement.createdBy} />
                : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>}
            </MetadataListItem>
            <MetadataListItem label="Recorded">
              <DateText value={statement.createdAt} withTime />
            </MetadataListItem>
            <MetadataListItem label="Controls">
              <Text hasTabularNumbers>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
            </MetadataListItem>
          </Facts>
          <PeekBlock title="Controls">
            {detail.failure && (
              <Banner
                status="error"
                role="alert"
                title="Could not load statement controls."
                endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
              />
            )}
            {detail.loading && !entries ? (
              <PeekSkeleton label="Loading statement" />
            ) : entries && (
              <>
                <Rows aria-label="Pinned controls preview">
                  {entries.map((entry) => (
                    <ListItem
                      key={entry.controlId}
                      label={<Text>{entry.controlTitle}</Text>}
                      description={(
                        <InlineFacts>
                          <InlineFact>Revision {entry.controlRevision}</InlineFact>
                          <InlineFact>{applicabilityLabels[entry.applicability]}</InlineFact>
                          <InlineFact>{entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}</InlineFact>
                        </InlineFacts>
                      )}
                    />
                  ))}
                </Rows>
                {detail.hasMore && (
                  <Link
                    href={statementPageHref(statement.id)}
                    hasUnderline
                    onClick={(event) => handleOpenRecord(event, statement.id)}
                  >
                    View all {statement.entryCount} controls
                  </Link>
                )}
              </>
            )}
          </PeekBlock>
        </>
      ) : null}
    </InfoDrawer>
  );
}
