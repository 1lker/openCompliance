import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { formatDate } from "../ui/format";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Page, PageFailure, PageHeaderMenu } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlDetailSection, { ControlFactsStrip, useStaleControlPins } from "./ControlDetailSection";
import { controlNextAction } from "./ControlHealthMark";
import { ControlRecordSkeleton } from "./ControlRecordSkeleton";
import {
  CONTROL_TAB_LABELS,
  CONTROL_TABS,
  controlLegacyRecordSearch,
  controlRecordSearch,
  controlsBackHref,
  isControlTab,
  sanitizeControlsFrom,
  type ControlTab,
} from "./links";
import { ControlSectionLevel } from "./outline";
import { confirmWriteScope, readAfterReplay } from "./revisionWrites";
import { SavedRevisionNotice } from "./SavedRevisionNotice";
import {
  ControlScopeError,
  listControlRevisions,
  retireControl,
  reviseControl,
  type Control,
  type ControlDefinition,
} from "./transport";
import { invalidateControlData } from "./useControlRegister";

/** The control a link opens. A link that names no revision opens the current one. */
export type FocusedControlTarget = {
  controlId: string;
  expectedRevision?: number;
  tab: ControlTab;
  /** True when the URL carried an explicit `tab=` parameter. */
  hasExplicitTab: boolean;
  /** True when opened at canonical `/controls/$controlId`, false at legacy `/controls?control=<id>`. */
  canonicalPath: boolean;
  /** Sanitized controls-register query params preserved for the Controls breadcrumb. */
  from?: string;
};
export type FocusedEvidenceRequestTarget = { controlId: string; requestId: string };

export type ControlsRoute =
  | { kind: "catalogue" }
  | { kind: "control"; focus: FocusedControlTarget | null }
  | { kind: "evidence-request"; focus: FocusedEvidenceRequestTarget | null };

function parseControlRevision(value: string): number | undefined {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) return undefined;
  const revision = Number(value);
  return revision >= 1 && revision <= 2147483647 ? revision : undefined;
}

const CONTROL_ROUTE_KEYS: ReadonlySet<string> = new Set(["view", "control", "controlId", "revision", "tab", "from"]);

export function parseControlsRoute(search: string): ControlsRoute {
  const params = new URLSearchParams(search);
  const keys = [...params.keys()];
  const hasSingleView = params.getAll("view").length === 1;

  if (!params.has("control") && !params.has("controlId") && !params.has("request") && !params.has("revision")) {
    return { kind: "catalogue" };
  }

  const controls = params.getAll("control");
  const controlIds = params.getAll("controlId");
  if (params.has("request")) {
    const requests = params.getAll("request");
    const valid = keys.every((k) => k === "view" || k === "control" || k === "request")
      && hasSingleView
      && controls.length === 1
      && controlIds.length === 0
      && requests.length === 1
      && isProgramRecordId(controls[0])
      && isProgramRecordId(requests[0]);
    return {
      kind: "evidence-request",
      focus: valid ? { controlId: controls[0]!, requestId: requests[0]! } : null,
    };
  }

  const canonicalPath = controlIds.length === 1 && controls.length === 0;
  const rawControlId = canonicalPath ? controlIds[0] : (controlIds.length === 0 && controls.length === 1 ? controls[0] : undefined);
  const revisions = params.getAll("revision");
  const expectedRevision = revisions.length === 1 ? parseControlRevision(revisions[0]!) : undefined;
  const rawTab = params.get("tab");
  const tab: ControlTab = isControlTab(rawTab) ? rawTab : "evidence";
  const hasExplicitTab = params.has("tab");
  const from = sanitizeControlsFrom(params.get("from"));
  const valid = keys.every((k) => CONTROL_ROUTE_KEYS.has(k))
    && hasSingleView
    && rawControlId !== undefined
    && (revisions.length === 0 || expectedRevision !== undefined)
    && isProgramRecordId(rawControlId);
  return {
    kind: "control",
    focus: valid ? {
      controlId: rawControlId!,
      ...(expectedRevision === undefined ? {} : { expectedRevision }),
      tab,
      hasExplicitTab,
      canonicalPath,
      ...(from ? { from } : {}),
    } : null,
  };
}

function validateControlRevisions(controlId: string, revisions: Control[], nextBefore: string | null): Control {
  const latest = revisions[0];
  if (
    !latest
    || revisions.length > REGISTER_PAGE_SIZE
    || !isProgramRecordId(latest.id)
    || latest.id !== controlId
    || revisions.some((revision, index) => index > 0 && revision.revision >= revisions[index - 1]!.revision)
    || (nextBefore !== null && nextBefore !== String(revisions.at(-1)?.revision))
  ) {
    throw new ControlScopeError();
  }
  return latest;
}

function isInvalidHistoryError(failure: unknown) {
  return failure instanceof Error && failure.message === "Invalid control history";
}

export default function FocusedControl({
  access,
  focus,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  focus: FocusedControlTarget | null;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (failure?: ApiError) => void;
}) {
  const [control, setControl] = useState<Control>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "not_found" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const stalePins = useStaleControlPins();
  const [editing, setEditing] = useState<Control>();
  const [retiring, setRetiring] = useState<Control>();
  const [retireBusy, setRetireBusy] = useState(false);
  const [retireError, setRetireError] = useState("");
  const [openReviewSignal, setOpenReviewSignal] = useState(0);
  const [openAddEvidenceSignal, setOpenAddEvidenceSignal] = useState(0);
  const retireRequestId = useRef<string | null>(null);
  const [receiptRefresh, setReceiptRefresh] = useState<{ kind: "loading" | "error"; receipt: Control }>();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const initialFocused = useRef(false);
  const pendingFocus = useRef(false);
  const pendingReceipt = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const controlId = focus?.controlId;
  const expectedRevision = focus?.expectedRevision;
  const activeTab: ControlTab = focus?.tab ?? "evidence";

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const readCurrent = useCallback(async (id: string, signal: AbortSignal) => {
    if (access.role !== "operator" || access.workspaceId === "demo") {
      throw new ControlScopeError();
    }
    const { revisions, nextBefore } = await listControlRevisions(access, id, null, withRequestTimeout(signal));
    return validateControlRevisions(id, revisions, nextBefore);
  }, [access]);

  const handleAccessError = useCallback((failure: unknown) => {
    const isAuthFailure = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
    const isUnavailable = failure instanceof ControlScopeError
      || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))
      || isInvalidHistoryError(failure);
    if (!isUnavailable) return false;
    setControl(undefined);
    setStatus("unavailable");
    if (isAuthFailure) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const recheckScope = useCallback(() => {
    setControl(undefined);
    setStatus("unavailable");
    onAccessChange();
  }, [onAccessChange]);

  useLayoutEffect(() => {
    if (!controlId) {
      setControl(undefined);
      setStatus("not_found");
      return;
    }
    const controller = new AbortController();
    const signal = controller.signal;
    initialFocused.current = false;
    setStatus("loading");
    setControl(undefined);

    void readCurrent(controlId, signal).then((latest) => {
      if (signal.aborted) return;
      setControl(latest);
      setStatus("ready");
    }).catch((failure: unknown) => {
      if (signal.aborted) return;
      setControl(undefined);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setStatus("unavailable");
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && (failure.status === 400 || failure.status === 404)) {
        setStatus("not_found");
        return;
      }
      const isUnavailable = failure instanceof ControlScopeError
        || isInvalidHistoryError(failure);
      setStatus(isUnavailable ? "unavailable" : "error");
    });

    return () => controller.abort();
  }, [controlId, attempt, readCurrent, onAccessChange]);

  useLayoutEffect(() => {
    if (status === "ready" && control && !initialFocused.current) {
      initialFocused.current = true;
      detailHeading.current?.focus();
    }
  }, [status, control]);

  useLayoutEffect(() => {
    if (pendingFocus.current && !editing && detailHeading.current) {
      pendingFocus.current = false;
      return focusAfterClosingModals(() => detailHeading.current);
    }
  }, [editing, control, receiptRefresh]);

  const refreshControlQuietly = useCallback(async () => {
    invalidateControlData(queryClient, access);
    const signal = lifetime.current?.signal;
    if (!controlId || !signal || signal.aborted) return;
    try {
      const latest = await readCurrent(controlId, signal);
      if (signal.aborted) return;
      setControl((shown) => (shown && shown.id === latest.id ? latest : shown));
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        handleAccessError(failure);
      }
      // Other transient failures stay quiet so an evidence change never clears the open control.
    }
  }, [access, controlId, handleAccessError, queryClient, readCurrent]);

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!control) return undefined;
    const nextLatest = await readCurrent(control.id, signal);
    if (nextLatest.revision <= control.revision) {
      throw new Error("Latest revision unavailable");
    }
    if (signal.aborted) return undefined;
    invalidateControlData(queryClient, access);
    setControl(nextLatest);
    detailHeading.current?.focus();
    return nextLatest;
  }

  async function revise(definition: ControlDefinition, requestId: string, signal: AbortSignal) {
    if (!editing) return undefined;
    const target = editing;
    try {
      const result = await reviseControl(access, target.id, target.revision, definition, requestId,
        withRequestTimeout(signal));
      invalidateControlData(queryClient, access);
      return result;
    } catch (failure) {
      if (signal.aborted) return undefined;
      if (failure instanceof ApiError && failure.status === 404) {
        const readable = await confirmWriteScope((readSignal) => readCurrent(target.id, readSignal), signal, {
          onRead: (current) => setControl((shown) => (shown && current.revision > shown.revision ? current : shown)),
          onLost: (lost) => { if (!handleAccessError(lost)) recheckScope(); },
        });
        if (!readable) return undefined;
        throw failure;
      }
      if (handleAccessError(failure)) return undefined;
      throw failure;
    }
  }

  async function loadLatestForEdit(signal: AbortSignal) {
    if (!editing) return;
    try {
      const latest = await readCurrent(editing.id, signal);
      if (latest.revision <= editing.revision) throw new Error("Latest revision unavailable");
      if (!signal.aborted) {
        invalidateControlData(queryClient, access);
        setControl(latest);
        setEditing(latest);
      }
    } catch (failure) {
      if (signal.aborted || handleAccessError(failure)) return;
      throw failure;
    }
  }

  function navigateRecord(next: { tab?: ControlTab; revision?: number }) {
    if (!controlId || !focus) return;
    const nextSearch = focus.canonicalPath
      ? controlRecordSearch(controlId, { tab: next.tab, revision: next.revision, from: focus.from })
      : controlLegacyRecordSearch(controlId, { tab: next.tab, revision: next.revision, from: focus.from });
    onNavigateSearch(nextSearch, { replace: true, settled: true });
  }

  function follow(revision: number) {
    if (!controlId || expectedRevision === undefined || expectedRevision === revision) return;
    navigateRecord({ tab: focus?.hasExplicitTab ? activeTab : undefined, revision });
  }

  function selectTab(nextTab: ControlTab) {
    if (!controlId || (nextTab === activeTab && focus?.hasExplicitTab)) return;
    navigateRecord({ tab: nextTab, revision: expectedRevision });
  }

  function showSaved(saved: Control) {
    setControl(saved);
    follow(saved.revision);
    toast.done("Control revision saved.");
    pendingFocus.current = true;
  }

  async function refreshReplayed(receipt: Control) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pendingReceipt.current) return;
    pendingReceipt.current = true;
    setReceiptRefresh({ kind: "loading", receipt });
    try {
      const latest = await readAfterReplay((readSignal) => readCurrent(receipt.id, readSignal), receipt, signal);
      if (signal.aborted) return;
      setReceiptRefresh(undefined);
      showSaved(latest);
    } catch (failure) {
      if (signal.aborted) return;
      if (handleAccessError(failure)) setReceiptRefresh(undefined);
      else setReceiptRefresh({ kind: "error", receipt });
    } finally {
      if (!signal.aborted) pendingReceipt.current = false;
    }
  }

  async function confirmRetire() {
    if (!retiring || retireBusy) return;
    const target = retiring;
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    const requestId = retireRequestId.current ?? (retireRequestId.current = createRequestId());
    setRetireBusy(true);
    setRetireError("");
    try {
      const { control: retired } = await retireControl(access, target.id, requestId, null, withRequestTimeout(signal));
      if (signal.aborted) return;
      invalidateControlData(queryClient, access);
      setControl(retired);
      setRetiring(undefined);
      retireRequestId.current = null;
      toast.done("Control retired.");
      pendingFocus.current = true;
    } catch (failure) {
      if (signal.aborted) return;
      if (handleAccessError(failure)) {
        setRetiring(undefined);
        return;
      }
      if (failure instanceof ApiError && failure.code === "control_retired") {
        setRetiring(undefined);
        void refreshControlQuietly();
        toast.done("Control is already retired.");
        return;
      }
      setRetireError("Could not retire this control. Try again.");
    } finally {
      if (!signal.aborted) setRetireBusy(false);
    }
  }

  const ahead = control !== undefined && expectedRevision !== undefined && expectedRevision > control.revision;
  const missing = !focus || status === "not_found";
  useOwnPageHeader(true);
  useRecordTitle(missing ? "Control not found" : undefined);
  const backHref = controlsBackHref(focus?.from);
  const crumbs = (
    <Breadcrumbs label="Control navigation">
      <BreadcrumbItem href={backHref}>Controls</BreadcrumbItem>
      <BreadcrumbItem isCurrent>
        {receiptRefresh || ahead || status !== "ready" ? "Control" : control?.title ?? "Control"}
      </BreadcrumbItem>
    </Breadcrumbs>
  );
  const openedFrom = control && expectedRevision !== undefined && control.revision > expectedRevision
    ? expectedRevision
    : undefined;

  if (missing) {
    return (
      <Page type="record" title="Control" breadcrumbs={crumbs}>
        <EmptyState
          headingLevel={2}
          title="Control not found"
          description="It may not exist in this workspace."
          actions={<Link href={backHref} hasUnderline>Back to controls</Link>}
        />
      </Page>
    );
  }
  if (status === "unavailable" || ahead) {
    return (
      <Page type="record" title="Control" breadcrumbs={crumbs}>
        <PageFailure
          kind="denied"
          announcement="alert"
          title="Control unavailable."
          description="This control is not available in the current workspace scope."
          action={<Button label="Back to controls" variant="secondary" href={backHref} />}
        />
      </Page>
    );
  }
  if (status === "error") {
    return (
      <Page type="record" title="Control" breadcrumbs={crumbs}>
        <PageFailure
          kind="load"
          title="Could not load the control."
          onRetry={() => setAttempt((n) => n + 1)}
        />
      </Page>
    );
  }
  if (status === "loading" || !control) {
    return <ControlRecordSkeleton />;
  }
  if (receiptRefresh) {
    return (
      <Page type="record" title="Control" breadcrumbs={crumbs}>
        <SavedRevisionNotice
          receipt={receiptRefresh.receipt}
          failed={receiptRefresh.kind === "error"}
          onRetry={() => void refreshReplayed(receiptRefresh.receipt)}
        />
      </Page>
    );
  }

  const tabs = (
    <TabList
      value={activeTab}
      onChange={(value) => { if (isControlTab(value)) selectTab(value); }}
      aria-label="Control sections"
    >
      {CONTROL_TABS.map((item) => (
        <Tab key={item} value={item} label={CONTROL_TAB_LABELS[item]} />
      ))}
    </TabList>
  );

  const canChange = !control.retirement && changesControl(access, control);
  const canRetire = !control.retirement && meets(access, MANAGE_CONTROL_REQUIRES);
  const nextAction = canChange ? controlNextAction(control) : null;
  const headerBusy = Boolean(editing) || retireBusy;

  const openRecordReview = () => {
    selectTab("details");
    setOpenReviewSignal((n) => n + 1);
  };
  const openAddEvidence = () => {
    selectTab("evidence");
    setOpenAddEvidenceSignal((n) => n + 1);
  };

  const primaryAction = nextAction?.kind === "review" ? (
    <Button label="Record review" variant="primary" isDisabled={headerBusy} onClick={openRecordReview} />
  ) : nextAction?.kind === "connect" ? (
    <Button label={nextAction.label} variant="primary" isDisabled={headerBusy} href={nextAction.href} />
  ) : nextAction?.kind === "evidence" ? (
    <Button label="Add evidence" variant="primary" isDisabled={headerBusy} onClick={openAddEvidence} />
  ) : nextAction?.kind === "edit" ? (
    <Button label="Edit control" variant="primary" isDisabled={headerBusy} onClick={() => setEditing(control)} />
  ) : undefined;

  const menuItems = [
    ...(canChange && nextAction?.kind !== "edit"
      ? [{ label: "Edit control", isDisabled: headerBusy, onClick: () => setEditing(control) }]
      : []),
    ...(canChange && nextAction?.kind !== "review"
      ? [{ label: "Record review", isDisabled: headerBusy, onClick: openRecordReview }]
      : []),
    ...(canRetire
      ? [{
        label: "Retire control",
        variant: "destructive" as const,
        isDisabled: headerBusy,
        onClick: () => {
          retireRequestId.current = null;
          setRetireError("");
          setRetiring(control);
        },
      }]
      : []),
  ];

  const retiredNotice = control.retirement ? (
    <Banner
      status="info"
      title="Retired control"
      description={[
        `Retired on ${formatDate(control.retirement.retiredAt)} by ${control.retirement.retiredBy?.displayName ?? control.retirement.retiredByMemberId}.`,
        "Excluded from active readiness and recurring evidence requests; history and evidence stay readable.",
        control.retirement.reason ? `Reason: ${control.retirement.reason}` : null,
      ].filter(Boolean).join(" ")}
    />
  ) : null;
  const revisionNotice = openedFrom !== undefined ? (
    <Banner
      status="warning"
      role="alert"
      title="The control revision changed."
      description={`Opened from revision ${openedFrom}. Showing current revision ${control.revision}.`}
    />
  ) : null;
  const notice = retiredNotice && revisionNotice ? (
    <ContentStack>
      {retiredNotice}
      {revisionNotice}
    </ContentStack>
  ) : (retiredNotice ?? revisionNotice ?? undefined);

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={control.title}
      description={control.objective}
      headingRef={detailHeading}
      primaryAction={primaryAction}
      secondaryActions={menuItems.length > 0 ? (
        <PageHeaderMenu label="More control actions" items={menuItems} />
      ) : undefined}
      tabs={tabs}
      facts={<ControlFactsStrip control={control} />}
      notice={notice}
      overlays={(
        <>
          <OverlayPresence value={editing ?? null}>
            {(activeEditing) => (
              <ControlDefinitionForm
                key={`${activeEditing.id}:${activeEditing.revision}`}
                access={access}
                initial={activeEditing}
                onAccessChange={onAccessChange}
                save={revise}
                onLoadLatest={loadLatestForEdit}
                onSaved={({ status: saved, control: receipt }) => {
                  setEditing(undefined);
                  if (saved === 200) void refreshReplayed(receipt);
                  else showSaved(receipt);
                }}
                onCancel={() => setEditing(undefined)}
              />
            )}
          </OverlayPresence>
          <OverlayPresence value={retiring ?? null}>
            {(target) => (
              <ConfirmDialog
                title={`Retire ${target.title}?`}
                description="This control leaves the active register, readiness counts, and recurring evidence requests. Its revision history, reviews, and evidence stay readable."
                actionLabel="Retire control"
                actionVariant="destructive"
                isBusy={retireBusy}
                error={retireError || undefined}
                returnFocusFallbackRef={detailHeading}
                onClose={() => { if (!retireBusy) setRetiring(undefined); }}
                onConfirm={() => void confirmRetire()}
              />
            )}
          </OverlayPresence>
        </>
      )}
    >
      <ControlSectionLevel value={2}>
        <ControlDetailSection
          access={access}
          control={control}
          openedFromRevision={openedFrom}
          activeTab={activeTab}
          onTabChange={selectTab}
          openReviewSignal={openReviewSignal}
          openAddEvidenceSignal={openAddEvidenceSignal}
          titleInPageHeader
          tabsInPageHeader
          factsInPageHeader
          stalePins={stalePins}
          onAccessError={handleAccessError}
          onReloadControl={reloadSelectedControl}
          onRefreshEvidence={() => void refreshControlQuietly()}
          onControlChange={(change) => {
            invalidateControlData(queryClient, access);
            setControl((current) => current && { ...current, ...change });
            if ("revision" in change) follow(change.revision);
          }}
        />
      </ControlSectionLevel>
    </Page>
  );
}
