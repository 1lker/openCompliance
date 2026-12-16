import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  PageFailure,
  RegisterTable,
  TightStack,
  TruncatedMachineValue,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { retentionKeys, retentionScope, useRetentionScopeGuard } from "./queries";
import { formatTombstonePeekParam, TombstonePeek } from "./TombstonePeek";
import { isRetentionScopeFailure, readRetentionTombstones } from "./transport";
import {
  SYSTEM_RETENTION_ACTOR,
  type EvidenceRetentionClass,
  type RetentionTombstone,
} from "./types";

function TombstoneActor({ tombstone, selfMemberId }: { tombstone: RetentionTombstone; selfMemberId: string }) {
  const { t } = useTranslation("workspace-admin");
  if (tombstone.deletedBy.id === SYSTEM_RETENTION_ACTOR) {
    return <Text type="supporting" color="secondary">{t("retention.scheduler")}</Text>;
  }
  return (
    <Person
      person={tombstone.deletedBy}
      markers={tombstone.deletedBy.id === selfMemberId ? t("retention.you") : undefined}
      size="supporting"
      inline
    />
  );
}

function tombstonePeekHref(evidenceClass: EvidenceRetentionClass | "all", tombstoneId: string): string {
  return workspaceHref("evidence-retention", {
    tab: "tombstones",
    ...(evidenceClass !== "all" ? { evidenceClass } : {}),
    peek: formatTombstonePeekParam(tombstoneId),
  });
}

export function TombstonesTab({
  access,
  evidenceClass,
  peekId,
  onCountChange,
  onPeekChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  evidenceClass: EvidenceRetentionClass | "all";
  peekId?: string | null;
  onCountChange?: (count: string | undefined) => void;
  onPeekChange?: (nextPeekId: string | null, options?: { replace?: boolean; unwindPeek?: boolean }) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { unavailable: scopeUnavailable, rejectScope } = useRetentionScopeGuard(access, onAccessChange);
  const filterScope = `${retentionScope(access)}:${evidenceClass}`;
  const [paging, setPaging] = useState<{ scope: string; cursors: Array<string | null> }>({
    scope: filterScope,
    cursors: [null],
  });
  const [localPeekId, setLocalPeekId] = useState<string | null>(null);

  const cursors = paging.scope === filterScope ? paging.cursors : [null];
  const pageNumber = cursors.length;
  const currentCursor = cursors[pageNumber - 1] ?? null;

  const tombstonesQuery = useQuery({
    queryKey: [...retentionKeys.tombstones(access, evidenceClass), currentCursor ?? "first"],
    queryFn: ({ signal }) => readRetentionTombstones(access, { evidenceClass, before: currentCursor }, signal),
    enabled: !scopeUnavailable,
    placeholderData: keepPreviousData,
  });
  const tombstonesError = tombstonesQuery.error;

  useLayoutEffect(() => {
    if (tombstonesError) rejectScope(tombstonesError);
  }, [tombstonesError, rejectScope]);

  const unavailable = scopeUnavailable || isRetentionScopeFailure(tombstonesError);
  const tombstones = unavailable ? [] : (tombstonesQuery.data?.tombstones ?? []);
  const nextBefore = !unavailable && !tombstonesQuery.isPlaceholderData
    ? (tombstonesQuery.data?.nextBefore ?? null)
    : null;
  const hasMore = nextBefore !== null;
  const activePeekId = onPeekChange ? (peekId ?? null) : localPeekId;

  function openPeek(tombstoneId: string, replace: boolean) {
    if (onPeekChange) {
      onPeekChange(tombstoneId, { replace });
    } else {
      setLocalPeekId(tombstoneId);
    }
  }

  function closePeek() {
    if (onPeekChange) {
      onPeekChange(null, { unwindPeek: true });
    } else {
      setLocalPeekId(null);
    }
  }

  function handlePageChange(target: number) {
    if (tombstonesQuery.isFetching || tombstonesQuery.isPlaceholderData || target < 1 || target === pageNumber) {
      return;
    }
    if (activePeekId !== null) {
      if (onPeekChange) onPeekChange(null, { replace: true });
      else setLocalPeekId(null);
    }
    if (target < pageNumber) {
      setPaging({ scope: filterScope, cursors: cursors.slice(0, Math.max(1, target)) });
    } else if (target > pageNumber && nextBefore !== null) {
      setPaging({ scope: filterScope, cursors: [...cursors, nextBefore] });
    }
  }

  const peekIndex = activePeekId ? tombstones.findIndex((item) => item.id === activePeekId) : -1;
  const peekTombstone = peekIndex >= 0 ? (tombstones[peekIndex] ?? null) : null;
  const previousTombstone = peekIndex > 0 ? tombstones[peekIndex - 1] : undefined;
  const nextTombstone = peekIndex >= 0 && peekIndex < tombstones.length - 1 ? tombstones[peekIndex + 1] : undefined;
  const isSettled = !tombstonesQuery.isPending && !tombstonesQuery.isPlaceholderData && !tombstonesQuery.isError;

  const columns: TableColumn<RetentionTombstone>[] = [
    {
      key: "record",
      header: t("retention.deletions.record"),
      width: proportional(1.3),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={tombstonePeekHref(evidenceClass, row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold">{t(`retention.classes.${row.evidenceClass}`)}</Text>
            </Link>
          )}
          supporting={<TruncatedMachineValue value={row.recordId} />}
        />
      ),
    },
    {
      key: "digest",
      header: t("retention.originalDigest"),
      width: pixel(180),
      renderCell: (row) => <TruncatedMachineValue value={row.originalDigest} />,
    },
    {
      key: "dates",
      header: t("retention.deletions.dates"),
      width: proportional(1.4),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Text type="supporting" hasTabularNumbers>
              <Trans ns="workspace-admin" i18nKey="retention.deletedDate" components={{ date: <DateText value={row.deletedAt} withTime /> }} />
            </Text>
          )}
          supporting={(
            <InlineFacts
              items={[
                <Trans ns="workspace-admin" i18nKey="retention.recordedDate" components={{ date: <DateText value={row.recordedAt} /> }} />,
                row.retentionDueAt ? <Trans ns="workspace-admin" i18nKey="retention.dueDate" components={{ date: <DateText value={row.retentionDueAt} /> }} /> : false,
              ]}
            />
          )}
        />
      ),
    },
    {
      key: "actor",
      header: t("retention.deletions.actor"),
      width: proportional(1.2),
      renderCell: (row) => (
        <TightStack>
          <Text>{t(`retention.trigger.${row.deletionTrigger}`)}</Text>
          <TombstoneActor tombstone={row} selfMemberId={access.memberId} />
        </TightStack>
      ),
    },
    {
      key: "reason",
      header: t("retention.reason"),
      width: proportional(1.3),
      renderCell: (row) => (
        <TightStack>
          <Text>{row.deletionReason}</Text>
          {row.dsrRequestId && (
            <Link
              href={workspaceHref("data-subject-requests", { request: row.dsrRequestId })}
            >
              {t("retention.dsr", { id: row.dsrRequestId })}
            </Link>
          )}
        </TightStack>
      ),
    },
  ];

  const narrowColumns: TableColumn<RetentionTombstone>[] = [
    {
      key: "tombstone",
      header: t("retention.deletionReceipt"),
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={tombstonePeekHref(evidenceClass, row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold">{t(`retention.classes.${row.evidenceClass}`)}</Text>
            </Link>
          )}
          supporting={(
            <InlineFacts
              items={[
                <TruncatedMachineValue key="id" value={row.recordId} as="span" />,
                <TruncatedMachineValue key="digest" value={row.originalDigest} as="span" />,
                t(`retention.trigger.${row.deletionTrigger}`),
                <Trans ns="workspace-admin" i18nKey="retention.deletedDate" components={{ date: <DateText value={row.deletedAt} withTime /> }} />,
                row.dsrRequestId ? t("retention.deletions.dsrShort", { id: row.dsrRequestId }) : false,
              ]}
            />
          )}
          body={<Text color="secondary">{row.deletionReason}</Text>}
        />
      ),
    },
  ];

  const showPagination = pageNumber > 1 || hasMore;
  const countText = !unavailable && tombstonesQuery.data
    ? t("retention.deletions.count", { count: tombstones.length, value: formatNumber(tombstones.length) })
    : undefined;

  useEffect(() => {
    onCountChange?.(countText);
    return () => onCountChange?.(undefined);
  }, [countText, onCountChange]);

  if (unavailable) {
    return (
      <PageFailure
        kind="denied"
        headingLevel={2}
        title={t("retention.deletions.unavailable")}
        description={t("retention.deletions.access")}
        action={onAccessChange
          ? <Button label={t("retention.recheck")} variant="secondary" onClick={() => onAccessChange()} />
          : undefined}
      />
    );
  }

  const pagination = showPagination ? (
    <Pager
      label={t("retention.deletions.pages")}
      page={pageNumber}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={tombstones.length}
      hasMore={hasMore}
      isDisabled={tombstonesQuery.isFetching || tombstonesQuery.isPlaceholderData}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <ContentStack as="section" aria-label={t("retention.deletionLog")}>
      {tombstonesQuery.isError && (
        <PageFailure
          kind={tombstones.length > 0 ? "refresh" : "load"}
          announcement="alert"
          headingLevel={2}
          title={t("retention.deletions.loadFailed")}
          description={tombstones.length > 0 ? t("retention.deletions.last") : t("retention.deletions.retry")}
          onRetry={() => void tombstonesQuery.refetch()}
        />
      )}

      {tombstonesQuery.isPending && tombstones.length === 0 ? (
        <RegionSkeleton label={t("retention.deletions.loading")} rows={4} />
      ) : tombstonesQuery.isError && tombstones.length === 0 ? null : tombstones.length === 0 && pageNumber > 1 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={t("retention.deletions.emptyPage")}
          description={t("retention.deletions.return")}
          actions={<Button label={t("retention.firstPage")} variant="secondary" onClick={() => handlePageChange(1)} />}
        />
      ) : tombstones.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={t("retention.deletions.empty")}
          description={t("retention.deletions.emptyHint")}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label={t("retention.deletionLog")}
          aria-busy={tombstonesQuery.isFetching}
          data={tombstones}
          idKey="id"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
          pagination={pagination}
        />
      )}

      <TombstonePeek
        peekId={activePeekId}
        tombstone={peekTombstone}
        isSettled={isSettled}
        selfMemberId={access.memberId}
        onClose={closePeek}
        onPrevious={previousTombstone ? () => openPeek(previousTombstone.id, true) : undefined}
        onNext={nextTombstone ? () => openPeek(nextTombstone.id, true) : undefined}
        hasNavigation={peekIndex >= 0 && tombstones.length > 1}
      />
    </ContentStack>
  );
}
