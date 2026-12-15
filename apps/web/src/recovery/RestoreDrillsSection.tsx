import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import type { Control } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRead } from "../settings/workspaceReads";
import { isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  PageFailure,
  Region,
  RegisterTable,
  TruncatedMachineValue,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { AttachDrillDrawer } from "./AttachDrillDrawer";
import {
  formatDrillDuration,
  formatDrillPeekParam,
  parseDrillPeekParam,
} from "./format";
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
      toast.done("Restore drill recorded");
      openPeek(drill.id, activePeekId !== null);
    },
    [activePeekId, goTo, openPeek, page, toast],
  );

  const handleAccessRefresh = useCallback(() => {
    setAttachingDrill(null);
    onAccessChange();
  }, [onAccessChange]);

  const handleAttached = useCallback(
    (control: Control) => {
      setAttachingDrill(null);
      toast.done("Restore drill attached", {
        href: controlRecordHref(control.id, { tab: "evidence" }),
      });
    },
    [toast],
  );

  const coordinated = useWorkspaceRead("restoreDrills", {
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
      header: "Performed",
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
      header: "Verification",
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
      header: "Performed by",
      width: proportional(1.1),
      renderCell: (row) => (
        <Person
          person={row.performedBy}
          markers={row.performedBy.id === access.memberId ? "You" : undefined}
          size="supporting"
          inline
        />
      ),
    },
    {
      key: "duration",
      header: "Time taken",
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
      header: "Restore drill",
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
                  markers={row.performedBy.id === access.memberId ? "You" : undefined}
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
    <Pagination
      variant="none"
      label="Restore drill pages"
      page={page}
      hasMore={hasMore}
      isDisabled={!settled}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <>
      <Region
        title="Restore drills"
        actions={(
          <Button
            label="Record restore drill"
            variant="secondary"
            onClick={() => setRecordingDrill(true)}
          />
        )}
      >
        {loading && <RegionSkeleton label="Loading restore drills" rows={3} />}
        {failure && !pageData && (
          coordinated ? (
            <Text color="secondary">Not available</Text>
          ) : (
            <PageFailure
              kind="load"
              headingLevel={3}
              title="Restore drills could not be loaded"
              isRetrying={isFetching}
              onRetry={retry}
            />
          )
        )}
        {failure && pageData && !coordinated && (
          <PageFailure
            kind="refresh"
            headingLevel={3}
            title="Restore drills could not be loaded"
            description={loadedAt ? undefined : "Showing the last loaded page."}
            loadedAt={loadedAt || undefined}
            isRetrying={isFetching}
            onRetry={retry}
          />
        )}
        {pageData && drills.length === 0 && page === 1 && (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No restore drills yet"
            description="Recorded restore drills appear here and can be attached to controls as evidence."
          />
        )}
        {pageData && (drills.length > 0 || page > 1) && (
          <ContentStack>
            {drills.length > 0 ? (
              <RegisterTable
                kind="log"
                aria-label="Restore drills"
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
                  title="No restore drills on this page"
                  description="Go back to an earlier page to view recorded restore drills."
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
