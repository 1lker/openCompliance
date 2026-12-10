import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useCallback, useId, useLayoutEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { apiErrorCode, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { useActionToast } from "../ui/feedback";
import { Page, TabPanel } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ConfigureRetentionDrawer } from "./ConfigureRetentionDrawer";
import { LegalHoldsTab } from "./LegalHoldsTab";
import { PlaceLegalHoldDrawer } from "./PlaceLegalHoldDrawer";
import {
  useRetentionOverview,
  useRetentionPreview,
  useRetentionScopeGuard,
  useRunRetentionMutation,
} from "./queries";
import { RetentionPreviewTab } from "./RetentionPreviewTab";
import { RetentionRulesTab } from "./RetentionRulesTab";
import { formatTombstonePeekParam, parseTombstonePeekParam } from "./TombstonePeek";
import { TombstonesTab } from "./TombstonesTab";
import { isRetentionScopeFailure, retentionErrorMessage } from "./transport";
import {
  EVIDENCE_CLASS_LABELS,
  isEvidenceRetentionClass,
  RETENTION_REASON_MAX,
  type EvidenceRetentionClass,
  type LegalHoldStatusFilter,
  type RetentionRuleSummary,
  type RetentionTab,
} from "./types";

const RETENTION_TABS: readonly RetentionTab[] = ["rules", "preview", "holds", "tombstones"];
const HOLD_STATUSES: readonly LegalHoldStatusFilter[] = ["active", "released", "all"];

type RetentionRouteState = {
  tab: RetentionTab;
  evidenceClass: EvidenceRetentionClass | "all";
  status: LegalHoldStatusFilter;
  peekId: string | null;
};

function parseRetentionRoute(search: string): RetentionRouteState {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const tab: RetentionTab = RETENTION_TABS.includes(rawTab as RetentionTab)
    ? (rawTab as RetentionTab)
    : "rules";
  const rawClass = params.get("evidenceClass");
  const evidenceClass: EvidenceRetentionClass | "all" = isEvidenceRetentionClass(rawClass)
    ? rawClass
    : "all";
  const rawStatus = params.get("status");
  const status: LegalHoldStatusFilter = HOLD_STATUSES.includes(rawStatus as LegalHoldStatusFilter)
    ? (rawStatus as LegalHoldStatusFilter)
    : "active";
  const peekId = tab === "tombstones" ? parseTombstonePeekParam(params.get("peek")) : null;
  return { tab, evidenceClass, status, peekId };
}

function buildRetentionSearch(route: RetentionRouteState): string {
  const params = new URLSearchParams({ view: "evidence-retention" });
  if (route.tab !== "rules") params.set("tab", route.tab);
  if (route.evidenceClass !== "all") params.set("evidenceClass", route.evidenceClass);
  if (route.tab === "holds" && route.status !== "active") params.set("status", route.status);
  if (route.tab === "tombstones" && route.peekId) {
    params.set("peek", formatTombstonePeekParam(route.peekId));
  }
  return `?${params.toString()}`;
}

export const EVIDENCE_RETENTION_DESCRIPTION =
  "Retention schedules by evidence class, deletion previews, legal holds and verifiable tombstones.";

/**
 * Evidence retention register (`/evidence-retention`): built on `<Page type="register">`
 * (`table-filter` template) with URL-synced tabs (`rules`, `preview`, `holds`, `tombstones`).
 */
export default function EvidenceRetentionPage({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const tabIdPrefix = useId();
  const route = useMemo(() => parseRetentionRoute(search), [search]);
  const { unavailable: scopeUnavailable, rejectScope, withdraw } = useRetentionScopeGuard(access, onAccessChange);

  const overviewQuery = useRetentionOverview(access, !scopeUnavailable);
  const previewQuery = useRetentionPreview(access, route.evidenceClass, route.tab === "preview" && !scopeUnavailable);
  const runMutation = useRunRetentionMutation(access);

  const [configuringRule, setConfiguringRule] = useState<RetentionRuleSummary | null>(null);
  const [placeHoldOpen, setPlaceHoldOpen] = useState(false);
  const [runDialogOpen, setRunDialogOpen] = useState(false);
  const [runReason, setRunReason] = useState("");
  const [runError, setRunError] = useState("");
  const { getRequestId: getRunRequestId, rotateRequestId: rotateRunRequestId } = useStableRequestId(
    JSON.stringify([route.evidenceClass, runReason.trim()]),
  );
  const savedRule = useRecentlySavedRow(route.tab);
  const savedHoldScopeKey = JSON.stringify([route.tab, route.status, route.evidenceClass]);
  const savedHold = useRecentlySavedRow(savedHoldScopeKey);

  const scopeError = isRetentionScopeFailure(overviewQuery.error)
    ? overviewQuery.error
    : isRetentionScopeFailure(previewQuery.error)
      ? previewQuery.error
      : null;

  useLayoutEffect(() => {
    if (scopeError) rejectScope(scopeError);
  }, [scopeError, rejectScope]);

  const handleChildAccessChange = useCallback(
    (error?: ApiError) => {
      withdraw();
      onAccessChange?.(error);
    },
    [onAccessChange, withdraw],
  );

  const updateRoute = useCallback(
    (
      patch: Partial<RetentionRouteState>,
      options?: { replace?: boolean; unwindPeek?: boolean },
    ) => {
      const nextTab = patch.tab ?? route.tab;
      const nextEvidenceClass = patch.evidenceClass ?? route.evidenceClass;
      const nextStatus = patch.status ?? route.status;
      const nextPeekId = patch.peekId !== undefined
        ? (nextTab === "tombstones" ? patch.peekId : null)
        : (nextTab === "tombstones" && nextTab === route.tab && nextEvidenceClass === route.evidenceClass
          ? route.peekId
          : null);
      const next: RetentionRouteState = {
        tab: nextTab,
        evidenceClass: nextEvidenceClass,
        status: nextStatus,
        peekId: nextPeekId,
      };
      onNavigateSearch(buildRetentionSearch(next), {
        replace: options?.replace ?? true,
        unwindPeek: options?.unwindPeek,
        settled: true,
      });
    },
    [onNavigateSearch, route.evidenceClass, route.peekId, route.status, route.tab],
  );

  const overview = overviewQuery.data;
  const preview = previewQuery.data;
  const canConfigureRetention = overview?.canConfigureRetention ?? false;
  const canManageLegalHolds = overview?.canManageLegalHolds ?? false;

  function openRunDialog() {
    rotateRunRequestId();
    setRunReason("");
    setRunError("");
    setRunDialogOpen(true);
  }

  function closeRunDialog() {
    if (runMutation.isPending) return;
    setRunDialogOpen(false);
    setRunReason("");
    setRunError("");
  }

  const runReasonError = codePointLength(runReason.trim()) > RETENTION_REASON_MAX
    ? `Enter at most ${RETENTION_REASON_MAX.toLocaleString()} characters.`
    : undefined;

  function submitRunRetention() {
    if (runReasonError) return;
    setRunError("");
    runMutation.mutate(
      {
        requestId: getRunRequestId("ret-run"),
        evidenceClass: route.evidenceClass,
        reason: runReason.trim() || null,
      },
      {
        onSuccess: (result) => {
          rotateRunRequestId();
          toast.done(
            `Retention run completed: ${result.deletedCount.toLocaleString()} deleted to tombstones, ${result.heldCount.toLocaleString()} held.`,
          );
          setRunDialogOpen(false);
          setRunReason("");
          setRunError("");
        },
        onError: (failure) => {
          if (rejectScope(failure)) {
            setRunDialogOpen(false);
            setRunReason("");
            setRunError("");
            return;
          }
          if (apiErrorCode(failure) === "request_id_reused") {
            rotateRunRequestId();
          }
          setRunError(retentionErrorMessage(failure, "Retention run could not be completed. Try again."));
        },
      },
    );
  }

  const unavailable = scopeUnavailable || scopeError !== null;
  if (unavailable) {
    return (
      <Page
        type="register"
        title="Evidence retention"
        description={EVIDENCE_RETENTION_DESCRIPTION}
      >
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Evidence retention unavailable</Heading>}
          description="Could not confirm access to evidence retention in this workspace."
          endContent={onAccessChange
            ? <Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />
            : undefined}
        />
      </Page>
    );
  }

  const primaryAction = route.tab === "holds" && canManageLegalHolds ? (
    <Button
      label="Place legal hold"
      variant="primary"
      onClick={(event) => {
        event.currentTarget.focus();
        setPlaceHoldOpen(true);
      }}
    />
  ) : route.tab === "preview" && canConfigureRetention && (preview?.eligibleCount ?? 0) > 0 ? (
    <Button
      label="Run retention now"
      variant="primary"
      onClick={(event) => {
        event.currentTarget.focus();
        openRunDialog();
      }}
    />
  ) : undefined;

  const panelId = `${tabIdPrefix}-panel`;
  const activeTabId = `${tabIdPrefix}-tab-${route.tab}`;

  const tabs = (
    <TabList
      role="tablist"
      value={route.tab}
      onChange={(value) => updateRoute({ tab: value as RetentionTab })}
      aria-label="Evidence retention sections"
    >
      <Tab id={`${tabIdPrefix}-tab-rules`} value="rules" label="Rules" panelId={panelId} />
      <Tab id={`${tabIdPrefix}-tab-preview`} value="preview" label="Deletion preview" panelId={panelId} />
      <Tab id={`${tabIdPrefix}-tab-holds`} value="holds" label="Legal holds" panelId={panelId} />
      <Tab id={`${tabIdPrefix}-tab-tombstones`} value="tombstones" label="Tombstones" panelId={panelId} />
    </TabList>
  );

  const runScopeText = route.evidenceClass === "all"
    ? "all configured evidence classes"
    : EVIDENCE_CLASS_LABELS[route.evidenceClass].toLowerCase();
  const eligibleCount = preview?.eligibleCount ?? 0;
  const heldCount = preview?.heldCount ?? 0;

  const overlays = (
    <>
      <ConfigureRetentionDrawer
        open={configuringRule !== null}
        rule={configuringRule}
        access={access}
        onClose={() => setConfiguringRule(null)}
        onSaved={(response) => savedRule.markSaved(response.rule.evidenceClass)}
        onAccessChange={handleChildAccessChange}
      />

      <PlaceLegalHoldDrawer
        open={placeHoldOpen}
        onClose={() => setPlaceHoldOpen(false)}
        access={access}
        defaultEvidenceClass={route.evidenceClass === "all" ? undefined : route.evidenceClass}
        onPlaced={(holdId) => savedHold.markSaved(holdId)}
        onAccessChange={handleChildAccessChange}
      />

      <ReasonDialog
        isOpen={runDialogOpen}
        onClose={closeRunDialog}
        title="Run retention now?"
        consequence={`Deletes ${eligibleCount.toLocaleString()} eligible ${eligibleCount === 1 ? "record" : "records"} across ${runScopeText} (${heldCount.toLocaleString()} held ${heldCount === 1 ? "record" : "records"} will be skipped). Stored bytes and personal fields are removed and replaced with an immutable digest tombstone, while previously exported handoff packages stay verifiable offline.`}
        reasonLabel="Reason"
        reasonPlaceholder="Optional note recorded in Activity for this manual retention run"
        reasonValue={runReason}
        onReasonChange={(value) => {
          setRunReason(value);
          if (runError) setRunError("");
        }}
        reasonError={runReasonError}
        isReasonOptional
        actionLabel="Run retention now"
        actionVariant="destructive"
        isSubmitting={runMutation.isPending}
        error={runError || undefined}
        onSubmit={submitRunRetention}
      />
    </>
  );

  const notice = overviewQuery.isError ? (
    <Banner
      status="error"
      role="alert"
      title={<Heading level={2}>Could not load evidence retention</Heading>}
      description={overview ? "Showing the last loaded retention summary." : "Try loading evidence retention again."}
      endContent={<Button label="Retry" variant="secondary" onClick={() => void overviewQuery.refetch()} />}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      title="Evidence retention"
      description={EVIDENCE_RETENTION_DESCRIPTION}
      primaryAction={primaryAction}
      tabs={tabs}
      notice={notice}
      overlays={overlays}
    >
      <TabPanel id={panelId} aria-labelledby={activeTabId}>
        {route.tab === "rules" && (
          overviewQuery.isPending && !overview ? (
            <PageSkeleton kind="register" label="Loading retention rules" rows={4} />
          ) : overview ? (
            <RetentionRulesTab
              access={access}
              overview={overview}
              isFetching={overviewQuery.isFetching}
              recentlySavedRowId={savedRule.recentlySavedRowId}
              onRecentlySavedEnd={savedRule.clearSaved}
              onConfigure={(rule) => setConfiguringRule(rule)}
            />
          ) : null
        )}

        {route.tab === "preview" && (
          <RetentionPreviewTab
            evidenceClass={route.evidenceClass}
            onEvidenceClassChange={(next) => updateRoute({ evidenceClass: next })}
            preview={preview}
            isPending={previewQuery.isPending}
            isFetching={previewQuery.isFetching}
            isError={previewQuery.isError}
            onRetry={() => void previewQuery.refetch()}
          />
        )}

        {route.tab === "holds" && (
          <LegalHoldsTab
            access={access}
            status={route.status}
            evidenceClass={route.evidenceClass}
            canManageLegalHolds={canManageLegalHolds}
            recentlySavedRowId={savedHold.recentlySavedRowId}
            onRecentlySavedEnd={savedHold.clearSaved}
            onHoldUpdated={(holdId) => savedHold.markSaved(holdId)}
            onStatusChange={(next) => updateRoute({ status: next })}
            onEvidenceClassChange={(next) => updateRoute({ evidenceClass: next })}
            onOpenPlaceHold={() => setPlaceHoldOpen(true)}
            onAccessChange={handleChildAccessChange}
          />
        )}

        {route.tab === "tombstones" && (
          <TombstonesTab
            access={access}
            evidenceClass={route.evidenceClass}
            peekId={route.peekId}
            onEvidenceClassChange={(next) => updateRoute({ evidenceClass: next })}
            onPeekChange={(nextPeekId, options) => updateRoute({ peekId: nextPeekId }, options)}
            onAccessChange={handleChildAccessChange}
          />
        )}
      </TabPanel>
    </Page>
  );
}
