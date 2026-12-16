import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Facts, ListRow, PageFailure, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { useStatementDetail } from "./queries";
import { statementPageHref } from "./route";
import { StatementDecision, StatementEntryMeta } from "./StatementControlList";
import StatementExportAction from "./StatementExportAction";
import type { Statement, StatementEntry } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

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
  onOpenControl?: (entry: StatementEntry, statement: Statement) => void;
  onAccessChange: (error?: ApiError) => void;
  onScopeError: (failure: unknown) => void;
  recordHref?: (id: string) => string;
}) {
  const { t } = useTranslation("audit-review");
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
      title={statement?.title ?? t("applicabilityStatement")}
      subtitle={t("applicabilityStatement")}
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
            label={t("openFullRecord")}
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
          title={t("statementNotFound")}
          description={t("itMayNotExistInThisWorkspaceOr")}
        />
      ) : detail.unavailable ? (
        <PageFailure
          kind="denied"
          title={t("statementUnavailable")}
          description={t("yourAccessToThisWorkspaceChangedWhileThis")}
          action={<Button label={t("recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
        />
      ) : loadingControls && !statement ? (
        <PeekSkeleton label={t("loadingStatement")} />
      ) : detail.failure && !statement ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadThisStatement")}
          onRetry={detail.retry}
        />
      ) : statement ? (
        <>
          <Facts placement="peek">
            <MetadataListItem label={t("recordedBy")}>
              {statement.createdBy
                ? <Person person={statement.createdBy} />
                : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>}
            </MetadataListItem>
            <MetadataListItem label={t("recorded")}>
              <DateText value={statement.createdAt} withTime />
            </MetadataListItem>
            <MetadataListItem label={t("controls")}>
              <Text hasTabularNumbers>{t("controlCount", { count: statement.entryCount, total: formatCount(statement.entryCount) })}</Text>
            </MetadataListItem>
          </Facts>
          <PeekBlock title={t("controls")}>
            {detail.failure && (
              <PageFailure
                kind={entries ? "refresh" : "load"}
                title={entries ? t("couldNotRefreshStatementControls") : t("couldNotLoadStatementControls")}
                description={entries && !detail.loadedAt ? t("showingTheLastLoadedControls") : undefined}
                loadedAt={entries ? detail.loadedAt : undefined}
                onRetry={detail.retry}
              />
            )}
            {loadingControls ? (
              <PeekSkeleton label={t("loadingStatement")} />
            ) : entries && (
              <>
                <OriginScope origin={statement.title}>
                  <Rows aria-label={t("pinnedControlsPreview")}>
                    {entries.map((entry) => (
                      <ListRow
                        key={entry.controlId}
                        title={entry.controlTitle}
                        href={controlRecordHref(entry.controlId, { revision: entry.controlRevision })}
                        onActivate={!isNarrow && onOpenControl ? () => onOpenControl(entry, statement) : undefined}
                        status={<StatementDecision entry={entry} />}
                        meta={<StatementEntryMeta entry={entry} />}
                      />
                    ))}
                  </Rows>
                </OriginScope>
                {detail.hasMore && (
                  <ActionLink isFlush
                    href={resolveRecordHref(statement.id)}
                    label={t("allControls", { total: formatCount(statement.entryCount) })}
                    onClick={(event) => handleOpenRecord(event, statement.id)}
                  />
                )}
              </>
            )}
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
