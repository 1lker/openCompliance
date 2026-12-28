import { usePageGroups } from "../ui/layout/GroupedRegister";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useCommentCounts } from "../comments/queries";
import type { OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import type { OwnerBatchOutcome } from "../controls/ownerBatchTransport";
import { useOwnerBatchSelection } from "../controls/useOwnerBatchSelection";
import { myWorkKeys } from "../my-work/queries";
import { useRegisterCsv } from "../register-export/useRegisterCsv";
import { RegisterImportDrawer } from "../register-import/RegisterImportDrawer";
import { useActionToast } from "../ui/feedback";
import { PageHeaderMenu } from "../ui/PageHeader";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { canReadReviewQuestions } from "./questionnaireRules";
import { vendorKeys } from "./queries";
import { buildVendorSearch, parseVendorRoute, vendorHref, type VendorRoute, type VendorTab } from "./route";
import { reassignVendorOwners, vendorListParams, type Vendor, type VendorSuggestion } from "./transport";
import { useVendors } from "./useVendors";
import {
  ApproveDrawer,
  OffboardDrawer,
  ReopenVendorDialog,
  ReviewDrawer,
  StartUseDialog,
  TierDrawer,
  VendorRiskDrawer,
  VendorFormDrawer,
  type VendorTask,
} from "./VendorDrawers";
import { VendorList } from "./VendorList";
import { VendorPeek } from "./VendorPeek";
import { VendorQuestionnairePage } from "./VendorQuestionnairePage";
import { VendorRecord } from "./VendorRecord";
import { VendorSuggestions } from "./VendorSuggestions";
import { DoraRegisterList } from "./dora/DoraRegisterList";
import { useKeepsDoraRegister } from "./dora/queries";
import { VendorTabs } from "./VendorTabs";

/** Bulk Reassign owner on the Vendors list: each moved vendor gets a new revision; ended vendors keep their owner. */
const vendorOwnerBatch: OwnerBatchRegister<OwnerBatchOutcome<"unchanged" | "ended">> = {
  noun: { get one() { return translate("vendorNoun"); }, get many() { return translate("vendorsNoun"); } },
  requestPrefix: "vendor-owner",
  describe: (count) => translate("reassign", { count, number: formatInlineCount(count) }),
  reassign: reassignVendorOwners,
};

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

export default function VendorRegister({
  access,
  search,
  verifyingNavigation = false,
  onNavigate,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  // Wait for the initial session check before reading vendors, and wait for session verification whenever
  // entering a vendor record so only one page heading renders and the record read waits for the session check,
  // while keeping VendorList mounted across settled in-view filter and tab updates.
  const verifiedRef = useRef(!verifyingNavigation);
  if (!verifyingNavigation) verifiedRef.current = true;
  const canManage = reachesSection(access, "manageVendors");
  const keepsDoraRegister = useKeepsDoraRegister(access);
  const route = useMemo(() => {
    const parsed = parseVendorRoute(search);
    // Suggestions are for whoever may add a vendor; anyone else's link to them opens the register.
    // The register of information opens only where the workspace keeps one.
    const isHidden = (parsed.view === "suggested" && !canManage) || (parsed.view === "dora" && !keepsDoraRegister);
    return isHidden ? { ...parsed, view: "all" as const } : parsed;
  }, [search, canManage, keepsDoraRegister]);
  const waitingForSession = !verifiedRef.current || (route.vendorId !== null && verifyingNavigation);
  const commentCounts = useCommentCounts(access, "vendor", !waitingForSession).data;
  const showsSuggestions = route.view === "suggested" && route.vendorId === null;
  const showsDoraRegister = route.view === "dora" && route.vendorId === null;
  const vm = useVendors(waitingForSession || showsSuggestions || showsDoraRegister ? null : route, onAccessChange);
  const [task, setTask] = useState<VendorTask | null>(null);
  const [suggestion, setSuggestion] = useState<VendorSuggestion | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const savedRowScopeKey = JSON.stringify([
    route.view,
    route.tier,
    route.status,
    route.owner,
    route.search,
    route.sort,
    route.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const toast = useActionToast();
  const canApprove = reachesSection(access, "approveVendor");
  const queryClient = useQueryClient();
  const tableRef = useRef<HTMLTableElement>(null);
  const groups = usePageGroups(access, "vendors", {
    rows: vm.page.data?.vendors ?? [], keyOf: route.grouped ? (row) => row.tier ?? "" : undefined, peekId: route.peekId,
  });
  const ownerBatch = useOwnerBatchSelection<Vendor>({
    access,
    rows: groups.visible,
    getLabel: (vendor) => vendor.name,
    canReassign: reachesSection(access, "reassignVendorOwners") && route.vendorId === null,
    register: vendorOwnerBatch,
    toolbarLabel: tVendor("bulkVendorActions"),
    scopeKey: savedRowScopeKey,
    tableRef,
    onAccessChange,
    onReassigned: (updatedIds) => {
      if (updatedIds.length === 1) markSaved(updatedIds[0]!);
      vm.reload();
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
  const csv = useRegisterCsv("vendors",
    vm.page.data && vm.page.data.total > 0 && route.view !== "suggested" && route.view !== "dora" ? vendorListParams({ ...route, view: route.view }) : null,
    onAccessChange, vm.page.data?.total);
  const navigate = (next: Partial<VendorRoute>, replace = false) =>
    onNavigateSearch(buildVendorSearch({ ...route, ...next }), { replace, settled: replace });

  function closePeek() {
    onNavigateSearch(buildVendorSearch({ ...route, peekId: null }), { unwindPeek: true, settled: true });
  }

  function stepPeek(peekId: string) {
    onNavigateSearch(buildVendorSearch({ ...route, peekId }), { replace: true, settled: true });
  }

  if (waitingForSession) return <WorkspacePending view="vendors" record={route.vendorId !== null} />;

  const openId = route.vendorId ?? route.peekId;
  const detail = openId !== null && vm.detail.data?.vendor.id === openId ? vm.detail.data : null;

  function registerImported() {
    void queryClient.invalidateQueries({ queryKey: vendorKeys.suggestions(access), exact: true });
    vm.reload();
  }

  function saved(message: string, vendorId?: string, openIn: "peek" | "record" = "record") {
    setTask(null);
    void queryClient.invalidateQueries({ queryKey: vendorKeys.suggestions(access), exact: true });
    if ((showsSuggestions || showsDoraRegister) && vendorId) {
      // The list being worked through stays in front, and does not hold the new vendor: it is one press away.
      toast.done(message, { href: vendorHref(vendorId) });
      return;
    }
    toast.done(message);
    if (vendorId && vendorId !== route.vendorId && vendorId !== route.peekId) {
      if (openIn === "peek" && route.vendorId === null) {
        markSaved(vendorId);
        navigate({ vendorId: null, peekId: vendorId, questionnaire: false });
        vm.reload();
      } else {
        navigate({ vendorId, peekId: null, tab: "reviews", section: null, questionnaire: false });
      }
    } else {
      if (route.vendorId === null) {
        markSaved(vendorId ?? route.peekId);
      }
      vm.reload();
    }
  }

  const isTaskAllowed = (candidate: VendorTask | null): candidate is VendorTask => {
    if (candidate === null) return false;
    if (candidate === "approve") return canApprove;
    return canManage;
  };

  const activeTask = !isTaskAllowed(task)
    ? null
    : task === "add"
      ? { kind: "add" as const, suggestion }
      : detail
        ? { kind: task, detail }
        : null;

  const drawer = (
    <OverlayPresence value={activeTask}>
      {(active) => {
        const props = { access, onClose: () => setTask(null), onAccessChange };
        if (active.kind === "add") {
          return (
            <VendorFormDrawer {...props} vendor={null} suggestion={active.suggestion} onSaved={(id, message) => saved(message, id, "peek")}
              onOpenExisting={(existing) => saved(tVendor("registered", { name: existing.name }), existing.id, "record")} />
          );
        }
        const vendor = active.detail.vendor;
        const done = (message: string) => saved(message);
        switch (active.kind) {
          case "edit": return <VendorFormDrawer {...props} vendor={vendor} onSaved={(_, message) => done(message)} />;
          case "tier": return <TierDrawer {...props} vendor={vendor} tiering={active.detail.tiering} onSaved={done} />;
          case "risk": return <VendorRiskDrawer {...props} vendor={vendor} onSaved={done} />;
          case "approve": return <ApproveDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
          case "use": return <StartUseDialog {...props} vendor={vendor} onSaved={done} />;
          case "review": return (
            <ReviewDrawer {...props} vendor={vendor} rule={active.detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
              today={todayUtc()} onSaved={done} />
          );
          case "offboard": return <OffboardDrawer {...props} vendor={vendor} today={todayUtc()} onSaved={done} />;
          case "reopen": return <ReopenVendorDialog {...props} vendor={vendor} onSaved={done} />;
          default: return null;
        }
      }}
    </OverlayPresence>
  );

  // Any vendor link opens the record, so one that names no vendor says so instead of showing the list.
  if (route.vendorId !== null) {
    const onTab = (tab: VendorTab | "questionnaire") => {
      if (tab === "questionnaire") navigate({ questionnaire: true, tab: "reviews", section: null });
      else navigate({ tab, section: null, questionnaire: false }, !route.questionnaire);
    };
    if (route.questionnaire && canReadReviewQuestions(access)) {
      return (
        <VendorQuestionnairePage
          route={route}
          state={vm.detail}
          access={access}
          onRetryVendor={vm.reload}
          onBackToList={() => navigate({ vendorId: null, peekId: null, questionnaire: false })}
          onTab={onTab}
          onTierSaved={(message) => saved(message)}
          onReviewSaved={(message) => {
            toast.done(message);
            navigate({ questionnaire: false, tab: "reviews" }, true);
            vm.reload();
          }}
          onAccessChange={onAccessChange}
        />
      );
    }
    return (
      <VendorRecord
        route={route.questionnaire ? { ...route, questionnaire: false } : route}
        state={vm.detail}
        access={access}
        overlays={drawer}
        onTask={setTask}
        onRetry={vm.reload}
        onOwnerSaved={(updated) => {
          vm.applyVendor(updated);
          vm.reload();
        }}
        onSaved={(message) => saved(message)}
        onBack={() => navigate({ vendorId: null, peekId: null, questionnaire: false })}
        onTab={onTab}
        onAccessChange={onAccessChange}
      />
    );
  }

  const vendors = groups.visible;
  const peekIndex = route.peekId ? vendors.findIndex((vendor) => vendor.id === route.peekId) : -1;
  const peekSummary = peekIndex >= 0 ? vendors[peekIndex]! : null;
  const previousPeekId = peekIndex > 0 ? vendors[peekIndex - 1]!.id : null;
  const nextPeekId = peekIndex >= 0 && peekIndex + 1 < vendors.length ? vendors[peekIndex + 1]!.id : null;

  // The register of information has its own preview.
  const activePeek = route.peekId !== null && !showsDoraRegister && !task
    ? { route, summary: peekSummary, state: vm.detail, previousId: previousPeekId, nextId: nextPeekId }
    : null;

  const overlays = (
    <>
      <OverlayPresence value={activePeek}>
        {(active) => (
          <VendorPeek
            access={access}
            route={active.route}
            summary={active.summary}
            state={active.state}
            canManage={canManage}
            canApprove={canApprove}
            previousId={active.previousId}
            nextId={active.nextId}
            onClose={closePeek}
            onStep={stepPeek}
            onRetry={vm.reload}
            onOwnerSaved={(updated) => {
              vm.applyVendor(updated);
              markSaved(updated.id);
              vm.reload();
            }}
            onTask={setTask}
            onNavigate={onNavigate}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
      {drawer}
      {ownerBatch.dialog}
      {canManage && (
        <RegisterImportDrawer access={access} register="vendors" isOpen={importOpen}
          onClose={() => setImportOpen(false)} onChanged={registerImported} onAccessChange={onAccessChange} />
      )}
    </>
  );

  const openAdd = (from: VendorSuggestion | null) => {
    setSuggestion(from);
    setTask("add");
  };
  const primaryAction = canManage
    ? <Button data-create-action="true" id="add-vendor" data-command-id="create-vendor" label={tVendor("addVendor")} variant="primary" onClick={() => openAdd(null)} />
    : undefined;

  const menuItems = [
    ...(canManage ? [{ label: tVendor("register-import:open"), onClick: () => setImportOpen(true) }] : []),
    ...csv,
  ];
  const secondaryActions = menuItems.length > 0
    ? <PageHeaderMenu label={tVendor("register-import:more.vendors")} items={menuItems} />
    : undefined;

  if (showsSuggestions) {
    return (
      <VendorSuggestions
        access={access}
        tabs={<VendorTabs access={access} route={route} onRoute={(next) => navigate(next, true)} />}
        primaryAction={primaryAction}
        secondaryActions={secondaryActions}
        overlays={overlays}
        onAdd={openAdd}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (showsDoraRegister) {
    return (
      <DoraRegisterList
        access={access}
        route={route}
        tabs={<VendorTabs access={access} route={route} onRoute={(next) => navigate(next, true)} />}
        primaryAction={primaryAction}
        secondaryActions={secondaryActions}
        overlays={overlays}
        onStep={stepPeek}
        onClosePeek={closePeek}
        onNavigate={onNavigate}
        onAccessChange={onAccessChange}
      />
    );
  }

  return (
    <VendorList
      access={access}
      commentCounts={commentCounts}
      route={route}
      state={vm.page}
      canManage={canManage}
      isReviewer={access.role === "reviewer"}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      overlays={overlays}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={clearSaved}
      tableRef={tableRef}
      groups={groups}
      selectAll={ownerBatch.selectAll}
      tablePlugins={ownerBatch.plugins}
      selectionToolbar={ownerBatch.selectionToolbar}
      batchNotice={ownerBatch.notice}
      onRetry={vm.reload}
      onRoute={navigate}
    />
  );
}
