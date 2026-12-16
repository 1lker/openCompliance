import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import type { Control } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRead } from "../settings/workspaceReads";
import { isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  Region,
  RegisterTable,
  TruncatedMachineValue,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { AttachDrillDrawer } from "./AttachDrillDrawer";
import { formatDrillDuration } from "./format";
import { formatDrillPeekParam, parseDrillPeekParam } from "./route";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { RecordRestoreDrillDrawer } from "./RecordRestoreDrillDrawer";
import { RestoreDrillPeek } from "./RestoreDrillPeek";
import type { RestoreDrill } from "./transport";
import { useRestoreDrillDetail, useRestoreDrills } from "./useRestoreDrills";

function drillPeekHref(drillId: string): string {
  return workspaceHref("setup-check", { peek: formatDrillPeekParam(drillId) });
}

function buildSetupCheckSearch(peekId: string | null): string {
  const params = new URLSearchParams();
  params.set("view", "setup-check");
  if (peekId) params.set("peek", formatDrillPeekParam(peekId));
  return `?${params.toString()}`;
}

/**
 * Restore drills region in Settings › Workspace: lists recorded backup restore verifications,
 * opens each drill in the shared `PeekPanel`, and lets permitted members attach a drill to a
 * control as evidence via the shared `RecordPicker` drawer.
 */
export function RestoreDrillsSection({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: { replace?: boolean; unwindPeek?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  if (!reachesSection(access, "restoreDrills")) return null;
  return (
    <RestoreDrillsSectionInner
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}

function RestoreDrillsSectionInner({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: { replace?: boolean; unwindPeek?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const {
    pageData,
    loadedAt,
    loading,
    failure,
    unavailable,
    isFetching,
    page,
    hasMore,
    settled,
    retry,
    goTo,
  } = useRestoreDrills(access);
  const [attachingDrill, setAttachingDrill] = useState<RestoreDrill | null>(null);
  const [recordingDrill, setRecordingDrill] = useState(false);
  const toast = useActionToast();

  const activePeekId = parseDrillPeekParam(new URLSearchParams(search).get("peek"));
  const drills = unavailable ? [] : (pageData?.drills ?? []);
  const peekIndex = activePeekId ? drills.findIndex((item) => item.id === activePeekId) : -1;
  const pagePeekDrill = peekIndex >= 0 ? (drills[peekIndex] ?? null) : null;
  const needsDetailLookup = activePeekId !== null && pagePeekDrill === null && !loading && !unavailable;
  const detailQuery = useRestoreDrillDetail(access, activePeekId, needsDetailLookup);
  const peekDrill = pagePeekDrill ?? detailQuery.drill;
  const previousDrill = peekIndex > 0 ? drills[peekIndex - 1] : undefined;
  const nextDrill = peekIndex >= 0 && peekIndex < drills.length - 1 ? drills[peekIndex + 1] : undefined;

  const openPeek = useCallback(
    (drillId: string, replace: boolean) => {
      onNavigateSearch(buildSetupCheckSearch(drillId), { replace, settled: true });
    },
    [onNavigateSearch],
  );

  const closePeek = useCallback(() => {
    onNavigateSearch(buildSetupCheckSearch(null), { replace: true, unwindPeek: true, settled: true });
  }, [onNavigateSearch]);

  const handlePageChange = useCallback(
    (target: number) => {
      if (!settled || target < 1 || target === page) return;
      if (activePeekId !== null) {
        onNavigateSearch(buildSetupCheckSearch(null), { replace: true, settled: true });
      }
      goTo(target);
    },
    [activePeekId, goTo, onNavigateSearch, page, settled],
  );

  const handleScopeFailure = useCallback(
    (err: unknown): boolean => {
      if (isAuthError(err)) {
        // A refused attach stays in its drawer with the chosen control while the drawer holds the refusal.
        refuseUnlessDeferred(onAccessChange, err, () => setAttachingDrill(null));
        return true;
      }
      return false;
    },
    [onAccessChange],
  );

  const handleRecorded = useCallback(
    (drill: RestoreDrill) => {
      setRecordingDrill(false);
      if (page !== 1) goTo(1);
      toast.done(t("recovery.list.recorded"));
      openPeek(drill.id, activePeekId !== null);
    },
    [activePeekId, goTo, openPeek, page, t, toast],
  );

  const handleAccessRefresh = useCallback(() => {
    setAttachingDrill(null);
    onAccessChange();
  }, [onAccessChange]);

  const handleAttached = useCallback(
    (control: Control) => {
      setAttachingDrill(null);
      toast.done(t("recovery.list.attached"), {
        href: controlRecordHref(control.id, { tab: "evidence" }),
      });
    },
    [t, toast],
  );

  // A failed read is the Workspace page's one banner; the region says only that its list is not available.
  useWorkspaceRead("restoreDrills", {
    failed: Boolean(failure) && !unavailable,
    hasResult: Boolean(pageData),
    loadedAt: loadedAt || undefined,
    isRetrying: isFetching,
    retry,
  });

  // The drawers stay mounted when the section withdraws: a drawer that holds a refused save keeps what was entered.
  const drawers = (
    <>
      <RecordRestoreDrillDrawer
        access={access}
        isOpen={recordingDrill}
        onClose={() => setRecordingDrill(false)}
        onRecorded={handleRecorded}
        onAccessChange={onAccessChange}
      />
      <AttachDrillDrawer
        access={access}
        drill={attachingDrill}
        isOpen={attachingDrill !== null}
        onClose={() => setAttachingDrill(null)}
        onAttached={handleAttached}
        onScopeFailure={handleScopeFailure}
        onAccessRefresh={handleAccessRefresh}
      />
    </>
  );

  if (unavailable) return drawers;

  const canAttach = reachesSection(access, "attachRestoreDrill");

  const columns: TableColumn<RestoreDrill>[] = [
    {
      key: "performed",
      header: t("recovery.performed"),
      width: proportional(1.4),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={drillPeekHref(row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold" hasTabularNumbers>
                <DateText value={row.performedAt} withTime />
              </Text>
            </Link>
          )}
          supporting={<TruncatedMachineValue value={row.sourceBackupDigest} />}
        />
      ),
    },
    {
      key: "verification",
      header: t("recovery.verification"),
      width: proportional(0.9),
      renderCell: (row) => (
        <LifecycleText
          kind="restore_drill"
          state={row.verifyRecoveryPassed ? "passed" : "failed"}
        />
      ),
    },
    {
      key: "performedBy",
      header: t("recovery.performedBy"),
      width: proportional(1.1),
      renderCell: (row) => (
        <Person
          person={row.performedBy}
          markers={row.performedBy.id === access.memberId ? t("recovery.you") : undefined}
          size="supporting"
          inline
        />
      ),
    },
    {
      key: "duration",
      header: t("recovery.duration"),
      width: pixel(110),
      renderCell: (row) => (
        <Text type="supporting" color="secondary" hasTabularNumbers>
          {formatDrillDuration(row.durationSeconds)}
        </Text>
      ),
    },
  ];

  const narrowColumns: TableColumn<RestoreDrill>[] = [
    {
      key: "performed",
      header: t("recovery.drill"),
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={drillPeekHref(row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold" hasTabularNumbers>
                <DateText value={row.performedAt} withTime />
              </Text>
            </Link>
          )}
          supporting={(
            <InlineFacts
              items={[
                <LifecycleText
                  key="state"
                  kind="restore_drill"
                  state={row.verifyRecoveryPassed ? "passed" : "failed"}
                  size="supporting"
                />,
                <Person
                  key="by"
                  person={row.performedBy}
                  markers={row.performedBy.id === access.memberId ? t("recovery.you") : undefined}
                  size="supporting"
                  inline
                />,
                formatDrillDuration(row.durationSeconds),
                <TruncatedMachineValue key="digest" value={row.sourceBackupDigest} as="span" />,
              ]}
            />
          )}
        />
      ),
    },
  ];

  const pagination = page > 1 || hasMore ? (
    <Pager
      label={t("recovery.list.pages")}
      page={page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={drills.length}
      hasMore={hasMore}
      isDisabled={!settled}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <>
      <Region
        title={t("recovery.drills")}
        actions={(
          <Button
            label={t("recovery.record")}
            variant="secondary"
            onClick={() => setRecordingDrill(true)}
          />
        )}
      >
        {loading && <RegionSkeleton label={t("recovery.list.loading")} rows={3} />}
        {failure && !pageData && <Text color="secondary">{t("recovery.list.unavailable")}</Text>}
        {pageData && drills.length === 0 && page === 1 && (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("recovery.list.empty")}
            description={t("recovery.list.emptyHint")}
          />
        )}
        {pageData && (drills.length > 0 || page > 1) && (
          <ContentStack>
            {drills.length > 0 ? (
              <RegisterTable
                kind="log"
                aria-label={t("recovery.drills")}
                aria-busy={isFetching || undefined}
                data={drills}
                columns={columns}
                narrowColumns={narrowColumns}
                idKey="id"
                pagination={pagination}
              />
            ) : (
              <>
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title={t("recovery.list.emptyPage")}
                  description={t("recovery.list.earlierPage")}
                />
                {pagination}
              </>
            )}
          </ContentStack>
        )}
      </Region>
      <RestoreDrillPeek
        peekId={attachingDrill === null && !recordingDrill ? activePeekId : null}
        drill={peekDrill}
        loading={activePeekId !== null && peekDrill === null && (loading || detailQuery.loading)}
        notFound={detailQuery.notFound}
        failed={detailQuery.failed}
        onRetry={detailQuery.retry}
        selfMemberId={access.memberId}
        canAttach={canAttach}
        onAttach={(drill) => setAttachingDrill(drill)}
        onClose={closePeek}
        onPrevious={previousDrill ? () => openPeek(previousDrill.id, true) : undefined}
        onNext={nextDrill ? () => openPeek(nextDrill.id, true) : undefined}
        hasNavigation={drills.length > 1 && peekIndex >= 0}
      />
      {drawers}
    </>
  );
}
