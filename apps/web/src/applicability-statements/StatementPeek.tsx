import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { useStatementDetail } from "./queries";
import { statementPageHref } from "./route";
import StatementExportAction from "./StatementExportAction";
import { applicabilityLabels, implementationLabels, type Statement } from "./transport";

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

function PeekSkeleton() {
  return (
    <VStack gap={3} aria-busy="true" aria-label="Loading statement">
      <Skeleton width="75%" height="var(--spacing-5)" />
      <Skeleton width="55%" height="var(--spacing-4)" />
      <Skeleton width="100%" height="var(--spacing-10)" />
      <Skeleton width="100%" height="var(--spacing-10)" />
    </VStack>
  );
}

/**
 * Heavy-record peek for an applicability statement (DESIGN.md 1.2 & 1.3), built on the shared `InfoDrawer`.
 * Summarizes the statement's facts and first controls, with `Open full record` and `Export statement` in the footer.
 */
export default function StatementPeek({
  access, statementId, initialStatement, narrow, onClose, onOpenRecord, onAccessChange, onScopeError,
}: {
  access: WorkspaceAccess;
  statementId: string;
  initialStatement?: Statement;
  narrow: boolean;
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
        <PeekSkeleton />
      ) : detail.failure && !statement ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load this statement."
          endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
        />
      ) : statement ? (
        <VStack gap={4}>
          <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
            <MetadataListItem label="Recorded by">
              {statement.createdBy
                ? <Person person={statement.createdBy} />
                : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>}
            </MetadataListItem>
            <MetadataListItem label="Recorded">
              <Text className="oc-whole-times"><DateText value={statement.createdAt} withTime /></Text>
            </MetadataListItem>
            <MetadataListItem label="Controls">
              <Text hasTabularNumbers>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
            </MetadataListItem>
          </MetadataList>
          <Divider />
          <VStack as="section" gap={2} aria-labelledby="statement-peek-controls-heading">
            <Heading id="statement-peek-controls-heading" level={3} accessibilityLevel={2}>Controls</Heading>
            {detail.failure && (
              <Banner
                status="error"
                role="alert"
                title="Could not load statement controls."
                endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
              />
            )}
            {detail.loading && !entries ? (
              <PeekSkeleton />
            ) : entries && (
              <>
                <List aria-label="Pinned controls preview" hasDividers edge="flush">
                  {entries.map((entry) => (
                    <ListItem
                      key={entry.controlId}
                      label={<Text>{entry.controlTitle}</Text>}
                      description={(
                        <Text type="supporting" color="secondary" className="oc-facts-line">
                          <Fact>Revision {entry.controlRevision}</Fact>
                          <Fact>{applicabilityLabels[entry.applicability]}</Fact>
                          <Fact>{entry.implementationStatus ? implementationLabels[entry.implementationStatus] : "Not recorded"}</Fact>
                        </Text>
                      )}
                    />
                  ))}
                </List>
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
          </VStack>
        </VStack>
      ) : null}
    </InfoDrawer>
  );
}
