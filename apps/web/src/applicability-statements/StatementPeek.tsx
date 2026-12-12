import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Facts, InlineFact, InlineFacts, PageFailure, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { useStatementDetail } from "./queries";
import { statementPageHref } from "./route";
import StatementExportAction from "./StatementExportAction";
import { applicabilityLabels, implementationLabels, type Statement, type StatementEntry } from "./transport";

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

/**
 * Heavy-record peek for an applicability statement (DESIGN.md 1.2 & 1.3), built on the shared `PeekPanel`.
 * Summarizes the statement's facts and first controls, with `Open full record` and `Export statement` in the footer.
 */
export default function StatementPeek({
  access,
  statementId,
  initialStatement,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onOpenRecord,
  onOpenControl,
  onAccessChange,
  onScopeError,
  recordHref,
}: {
  access: WorkspaceAccess;
  statementId: string;
  initialStatement?: Statement;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onOpenRecord: (id: string) => void;
  onOpenControl?: (entry: StatementEntry, statementTitle: string) => void;
  onAccessChange: (error?: ApiError) => void;
  onScopeError: (failure: unknown) => void;
  recordHref?: (id: string) => string;
}) {
  const detail = useStatementDetail(access, statementId, onAccessChange, initialStatement);
  const isNarrow = useIsNarrow();
  const resolveRecordHref = recordHref ?? statementPageHref;
  const matchesStatement = detail.data?.statement.id === statementId;
  const statement = matchesStatement
    ? detail.statement
    : (detail.notFound || detail.unavailable ? undefined : initialStatement);
  const entries = matchesStatement ? detail.data?.items : undefined;
  const loadingControls = !entries && !detail.failure && !detail.notFound && !detail.unavailable && (detail.loading || !detail.settled);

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
    <PeekPanel
      title={statement?.title ?? "Applicability statement"}
      subtitle="Applicability statement"
      isOpen
      wholeTimes
      focusKey={statementId}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={statement && !detail.notFound && !detail.unavailable ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={resolveRecordHref(statement.id)}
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
      ) : loadingControls && !statement ? (
        <PeekSkeleton label="Loading statement" />
      ) : detail.failure && !statement ? (
        <PageFailure
          kind="load"
          title="Could not load this statement."
          onRetry={detail.retry}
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
              <PageFailure
                kind={entries ? "refresh" : "load"}
                title={entries ? "Could not refresh statement controls." : "Could not load statement controls."}
                description={entries && !detail.loadedAt ? "Showing the last loaded controls." : undefined}
                loadedAt={entries ? detail.loadedAt : undefined}
                onRetry={detail.retry}
              />
            )}
            {loadingControls ? (
              <PeekSkeleton label="Loading statement" />
            ) : entries && (
              <>
                <Rows aria-label="Pinned controls preview">
                  {entries.map((entry) => (
                    <ListItem
                      key={entry.controlId}
                      label={(
                        <OriginScope origin={statement.title}>
                          <Link
                            href={controlRecordHref(entry.controlId, { revision: entry.controlRevision })}
                            hasUnderline
                            onClick={!isNarrow && onOpenControl ? (event) => {
                              if (!isPlainLeftClick(event)) return;
                              event.preventDefault();
                              onOpenControl(entry, statement.title);
                            } : undefined}
                          >
                            {entry.controlTitle}
                          </Link>
                        </OriginScope>
                      )}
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
                    href={resolveRecordHref(statement.id)}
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
    </PeekPanel>
  );
}
