import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, Page } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { riskRegisterKeys } from "./queries";
import RiskForm from "./RiskForm";
import RiskPeek from "./RiskPeek";
import RiskRecordPage from "./RiskRecordPage";
import RiskRegisterTable from "./RiskRegisterTable";
import { buildRiskSearch, parseRiskRoute, type RiskTab } from "./route";
import { readRisk, type Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { useRiskRegister } from "./useRiskRegister";

export default function RiskRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseRiskRoute(search), [search]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(
    route.riskId ? `record:${route.riskId}` : "list",
  );
  const vm = useRiskRegister(access, onAccessChange, (riskId) => {
    if (route.riskId === null) markSaved(riskId);
  });
  const { records } = vm;
  const canManage = reachesSection(access, "manageRisks");
  const canDecideAcceptance = reachesSection(access, "decideRiskAcceptance");
  const canReadHistory = reachesSection(access, "riskHistory");
  const openerId = useRef<string | undefined>(undefined);
  const previouslyOpen = useRef(false);
  const savedHeading = useRef<HTMLHeadingElement>(null);
  const wasReceipt = useRef(false);
  const formOpen = canManage && vm.form !== undefined;
  const receiving = vm.receipt !== undefined;
  const [staleTreatmentPins, setStaleTreatmentPins] = useState<Set<string>>(() => new Set());
  const loading = records.status === "loading";
  const cursor = records.page?.nextBefore ?? null;
  const acceptanceHost: AcceptanceHost = {
    mutationSignal: records.mutationSignal,
    withdrawScope: records.withdrawScope,
    rejectScope: records.rejectScope,
    remember: vm.remember,
    forget: vm.forget,
    reloadRisk: vm.reloadRisk,
  };

  const activeId = route.riskId ?? route.peekId;
  const listed = activeId ? records.page?.items.find((item) => item.id === activeId) : undefined;
  const needsDetailRead = Boolean(activeId && records.page && !listed && records.status !== "unavailable");
  const detailQuery = useQuery({
    queryKey: riskRegisterKeys.detail(access, activeId ?? ""),
    queryFn: ({ signal }) => readRisk(access, activeId!, withRequestTimeout(signal)),
    enabled: needsDetailRead,
  });

  const detailError = detailQuery.error;
  const { withdrawScope } = records;
  useEffect(() => {
    if (!detailError) return;
    if (detailError instanceof ControlScopeError || isAuthError(detailError)) {
      withdrawScope(detailError);
    }
  }, [detailError, withdrawScope]);

  const detailMissing = detailError instanceof ApiError && detailError.status === 404;
  const activeRisk = detailMissing ? undefined : (listed ?? (detailQuery.data?.id === activeId ? detailQuery.data : undefined));
  const detailStatus: "loading" | "ready" | "missing" | "error" = activeRisk
    ? "ready"
    : detailMissing
      ? "missing"
      : detailQuery.isError || (!records.page && records.status === "error")
        ? "error"
        : "loading";
  const recordRefreshFailure = activeRisk
    ? (needsDetailRead && detailQuery.isError && !isAuthError(detailError) && !(detailError instanceof ControlScopeError) && !detailMissing
      ? {
        loadedAt: detailQuery.dataUpdatedAt > 0 ? detailQuery.dataUpdatedAt : undefined,
        onRetry: () => void detailQuery.refetch(),
        isRetrying: detailQuery.isRefetching,
      }
      : !needsDetailRead && records.status === "error"
        ? {
          loadedAt: records.loadedAt,
          onRetry: () => records.load(null),
          isRetrying: records.busy,
        }
        : undefined)
    : undefined;

  useLayoutEffect(() => {
    const shouldFocusOpener = (previouslyOpen.current && !formOpen && !receiving) || (wasReceipt.current && !receiving);
    const shouldFocusSaved = !wasReceipt.current && receiving;
    previouslyOpen.current = formOpen;
    wasReceipt.current = receiving;
    if (shouldFocusSaved) {
      return focusAfterClosingModals(() => savedHeading.current);
    }
    if (shouldFocusOpener) {
      const targetId = openerId.current;
      if (targetId) {
        return focusAfterClosingModals(() => document.getElementById(targetId));
      }
    }
  }, [formOpen, receiving]);

  function edit(risk: "new" | Risk, id: string) {
    openerId.current = id;
    vm.openForm(risk);
  }

  function openPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId }), { replace: route.peekId !== null, settled: true });
  }

  function stepPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId }), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildRiskSearch({}), { unwindPeek: true, settled: true });
  }

  function selectTab(tab: RiskTab) {
    if (!route.riskId) return;
    onNavigateSearch(buildRiskSearch({ riskId: route.riskId, tab }), { replace: true });
  }

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState title="Risk register unavailable" headingLevel={2}
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
      </Page>
    );
  }

  if (vm.receipt) {
    const failed = vm.receipt.state === "error";
    return (
      <Page type="register">
        <Banner
          status={failed ? "warning" : "info"}
          role={failed ? "alert" : "status"}
          title={<Heading level={2} ref={savedHeading} tabIndex={-1}>{`Risk revision ${vm.receipt.risk.revision} was saved`}</Heading>}
          description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
          endContent={failed ? <Button label="Retry" onClick={vm.retryReceipt} /> : undefined}
        />
      </Page>
    );
  }

  const formDrawer = (
    <OverlayPresence value={formOpen ? { initial: vm.initial } : null}>
      {(active) => (
        <RiskForm
          key={active.initial ? `${active.initial.id}:${active.initial.revision}` : "new"}
          access={access}
          initial={active.initial}
          busy={vm.busy}
          conflict={vm.conflict}
          error={vm.error}
          onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
          onScopeAccessError={records.rejectScope}
          save={(input) => void vm.save(input)}
          reload={() => void vm.reload()}
          cancel={vm.closeForm}
        />
      )}
    </OverlayPresence>
  );

  if (route.riskId !== null) {
    return (
      <RiskRecordPage
        access={access}
        risk={activeRisk}
        status={detailStatus}
        refreshFailure={recordRefreshFailure}
        tab={route.tab}
        formOpen={formOpen}
        loading={loading}
        staleTreatmentPins={staleTreatmentPins}
        acceptanceHost={acceptanceHost}
        overlays={formDrawer}
        onTab={selectTab}
        onRetry={() => {
          if (!records.page) records.load(null);
          else void detailQuery.refetch();
        }}
        onReassess={(risk, id) => edit(risk, id)}
        onAccessError={records.rejectScope}
        onStaleTreatmentPin={(pin) => setStaleTreatmentPins((previous) => new Set([...previous, pin]))}
        onReloadRisk={vm.reloadRisk}
      />
    );
  }

  if (!records.page && loading) return <WorkspacePending view="risk-register" />;

  const pageActions = (
    <ScopePageActions label="risks" status={records.status} hasOlder={cursor !== null}
      disabled={formOpen} load={() => void records.load(cursor)} />
  );

  const items = records.page?.items ?? [];
  const peekIndex = route.peekId !== null ? items.findIndex((item) => item.id === route.peekId) : -1;
  const previousRisk = peekIndex > 0 ? items[peekIndex - 1] : undefined;
  const nextRisk = peekIndex >= 0 && peekIndex < items.length - 1 ? items[peekIndex + 1] : undefined;

  const overlays = (
    <>
      <OverlayPresence value={route.peekId !== null && !formOpen ? {
        risk: activeRisk,
        status: detailStatus,
        peekId: route.peekId,
        previousId: previousRisk?.id,
        nextId: nextRisk?.id,
        hasNavigation: peekIndex >= 0 && items.length > 1,
      } : null}>
        {(active) => (
          <RiskPeek
            risk={active.risk}
            status={active.status}
            isOpen
            disabled={loading}
            canManage={canManage}
            canReadHistory={canReadHistory}
            focusKey={active.peekId}
            onClose={closePeek}
            onPrevious={active.previousId ? () => stepPeek(active.previousId!) : undefined}
            onNext={active.nextId ? () => stepPeek(active.nextId!) : undefined}
            hasNavigation={active.hasNavigation}
            onRetry={() => {
              if (!records.page) void records.load(null);
              else void detailQuery.refetch();
            }}
            onReassess={(risk) => edit(risk, `peek-reassess-${risk.id}`)}
          />
        )}
      </OverlayPresence>
      {formDrawer}
    </>
  );

  return (
    <Page
      type="register"
      primaryAction={canManage && records.page ? (
        <Button id="add-risk" label="Add risk" variant="primary" isDisabled={loading || formOpen}
          onClick={() => edit("new", "add-risk")} />
      ) : undefined}
      overlays={overlays}
    >
      {records.page?.items.length ? (
        <RiskRegisterTable
          risks={records.page.items}
          currentId={route.peekId}
          onOpenPeek={openPeek}
          pagination={pageActions}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
        />
      ) : (
        <ContentStack>
          {records.page && (
            <EmptyState
              title={canManage ? "No risks yet" : canDecideAcceptance ? "No risks waiting for you" : "No risks assigned to you"}
              headingLevel={2}
              description={canManage
                ? "Add a risk with its owner, likelihood, impact and how it is treated."
                : canDecideAcceptance
                  ? "Risks with acceptance proposals or where you are named as the risk owner appear here."
                  : "Risks where you are named as the risk owner appear here."}
            />
          )}
          {pageActions}
        </ContentStack>
      )}
    </Page>
  );
}
