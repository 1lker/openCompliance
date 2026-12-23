import { useTranslation } from "react-i18next";
import { StatusMark } from "../ui/status/StatusMark";
import { applicabilityLabel } from "./ControlFields";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { CommentCount } from "../comments/CommentCount";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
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
import { Page, PageFailure, PageHeaderMenu, useTabPanelIds } from "../ui/layout";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlDetailSection, {
  ControlFactsStrip,
  useStaleControlPins,
  type EvidenceAddKind,
} from "./ControlDetailSection";
import { controlNextAction } from "./ControlHealthMark";
import { ControlRecordSkeleton } from "./ControlRecordSkeleton";
import {
  CONTROL_TAB_LABELS,
  sectionCount,
  CONTROL_TABS,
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
import { PageUnavailable } from "../routes/ViewUnavailable";
import { RecordNotFound } from "../ui/states";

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

type MenuItems = NonNullable<MoreMenuProps["items"]>;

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
  const { t } = useTranslation("controls-frameworks");
  const [control, setControl] = useState<Control>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "not_found" | "unavailable">("loading");
  const [attempt, setAttempt] = useState(0);
  const stalePins = useStaleControlPins();
  const [editing, setEditing] = useState<Control & { nextApplicability?: Control["applicability"] }>();
  const [retiring, setRetiring] = useState<Control>();
  const [retireReason, setRetireReason] = useState("");
  const [retireBusy, setRetireBusy] = useState(false);
  const [retireError, setRetireError] = useState("");
  const [pendingReviewOpen, setPendingReviewOpen] = useState(false);
  const [pendingIntervalOpen, setPendingIntervalOpen] = useState(false);
  const [pendingEvidenceAction, setPendingEvidenceAction] = useState<EvidenceAddKind | null>(null);
  const retireRequest = useRef<{ key: string; id: string } | null>(null);
  const [receiptRefresh, setReceiptRefresh] = useState<{ kind: "loading" | "error"; receipt: Control }>();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const headerReviewButton = useRef<HTMLButtonElement>(null);
  const initialFocused = useRef(false);
  const pendingFocus = useRef(false);
  const pendingReceipt = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const controlId = focus?.controlId;
  const expectedRevision = focus?.expectedRevision;
  const activeTab: ControlTab = focus?.tab ?? "evidence";
  const { tabId, panelId } = useTabPanelIds<ControlTab>();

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
        return;
      }
      // The change is saved and the open control stays, but what it says can be older than the change.
      toast.failed(t("couldNotRefreshControl"));
    }
  }, [access, controlId, handleAccessError, queryClient, readCurrent, t, toast]);

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!control) return undefined;
    const nextLatest = await readCurrent(control.id, signal);
    if (nextLatest.revision <= control.revision) {
      throw new Error(t("latestRevisionUnavailable"));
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
      if (latest.revision <= editing.revision) throw new Error(t("latestRevisionUnavailable"));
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
    const nextSearch = controlRecordSearch(controlId, { tab: next.tab, revision: next.revision, from: focus.from });
    onNavigateSearch(nextSearch, { replace: true, settled: true });
  }

  function follow(revision: number) {
    if (!controlId || expectedRevision === undefined || expectedRevision === revision) return;
    navigateRecord({ tab: focus?.hasExplicitTab ? activeTab : undefined, revision });
  }

  function selectTab(nextTab: ControlTab) {
    if (nextTab !== "details") {
      setPendingReviewOpen(false);
      setPendingIntervalOpen(false);
    }
    if (nextTab !== "evidence") setPendingEvidenceAction(null);
    if (!controlId || (nextTab === activeTab && focus?.hasExplicitTab)) return;
    navigateRecord({ tab: nextTab, revision: expectedRevision });
  }

  const handleReviewOpenHandled = useCallback(() => setPendingReviewOpen(false), []);
  const handleIntervalOpenHandled = useCallback(() => setPendingIntervalOpen(false), []);
  const handleEvidenceActionHandled = useCallback(() => setPendingEvidenceAction(null), []);

  function showSaved(saved: Control) {
    setControl(saved);
    follow(saved.revision);
    toast.done(t("controlRevisionSaved"));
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
    const trimmedReason = retireReason.trim();
    const reason = trimmedReason.length > 0 ? trimmedReason : null;
    const key = JSON.stringify({ id: target.id, reason });
    if (retireRequest.current?.key !== key) {
      retireRequest.current = { key, id: createRequestId() };
    }
    const requestId = retireRequest.current.id;
    setRetireBusy(true);
    setRetireError("");
    try {
      const { control: retired } = await retireControl(access, target.id, requestId, reason, withRequestTimeout(signal));
      if (signal.aborted) return;
      invalidateControlData(queryClient, access);
      setControl(retired);
      setRetiring(undefined);
      setRetireReason("");
      retireRequest.current = null;
      toast.done(t("controlRetired"));
      pendingFocus.current = true;
    } catch (failure) {
      if (signal.aborted) return;
      if (handleAccessError(failure)) {
        setRetiring(undefined);
        return;
      }
      if (failure instanceof ApiError && failure.code === "control_retired") {
        setRetiring(undefined);
        setRetireReason("");
        retireRequest.current = null;
        void refreshControlQuietly();
        toast.done(t("controlIsAlreadyRetired"));
        return;
      }
      setRetireError(t("couldNotRetireThisControlTryAgain"));
    } finally {
      if (!signal.aborted) setRetireBusy(false);
    }
  }

  const ahead = control !== undefined && expectedRevision !== undefined && expectedRevision > control.revision;
  const missing = !focus || status === "not_found";
  useOwnPageHeader(true);
  useRecordTitle(missing ? t("controlNotFound") : undefined);
  const backHref = controlsBackHref(focus?.from);
  const crumbs = (
    <Breadcrumbs label={t("controlNavigation")}>
      <BreadcrumbItem href={backHref}>{t("controls")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>
        {receiptRefresh || ahead || status !== "ready" ? t("control") : control?.title ?? t("control")}
      </BreadcrumbItem>
    </Breadcrumbs>
  );
  const openedFrom = control && expectedRevision !== undefined && control.revision > expectedRevision
    ? expectedRevision
    : undefined;

  if (missing) {
    return (
      <Page type="record" title={t("control")} breadcrumbs={crumbs}>
        <RecordNotFound title={t("controlNotFound")} back={{ href: backHref, label: t("backToControls") }} />
      </Page>
    );
  }
  if (status === "unavailable" || ahead) {
    return (
      <Page type="record" title={t("control")} breadcrumbs={crumbs}>
        <PageUnavailable back={{ href: backHref, label: t("backToControls") }} />
      </Page>
    );
  }
  if (status === "error") {
    return (
      <Page type="record" title={t("control")} breadcrumbs={crumbs}>
        <PageFailure
          kind="load"
          title={t("couldNotLoadTheControl")}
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
      <Page type="record" title={t("control")} breadcrumbs={crumbs}>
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
      role="tablist"
      value={activeTab}
      onChange={(value) => { if (isControlTab(value)) selectTab(value); }}
      aria-label={t("controlSections")}
    >
      {CONTROL_TABS.map((item) => (
        <Tab
          key={item}
          id={tabId(item)}
          panelId={panelId(item)}
          value={item}
          label={item === "evidence" ? t("overview") : CONTROL_TAB_LABELS[item]}
          endContent={item === "comments"
            ? <CommentCount access={access} kind="control" recordId={control.id} />
            : item !== "evidence" && <TabCount value={sectionCount(control, item)} />}
        />
      ))}
    </TabList>
  );

  const canChange = !control.retirement && changesControl(access, control);
  const canRetire = !control.retirement && meets(access, MANAGE_CONTROL_REQUIRES);
  const nextAction = canChange ? controlNextAction(control, access) : null;
  const headerBusy = Boolean(editing) || retireBusy;
  const evidenceAddInHeader = nextAction?.kind === "evidence";
  const reviewInHeader = nextAction?.kind === "review";

  const openRecordReview = () => {
    setPendingReviewOpen(true);
    if (activeTab !== "details" || !focus?.hasExplicitTab) {
      navigateRecord({ tab: "details", revision: expectedRevision });
    }
  };
  const openReviewInterval = () => {
    setPendingIntervalOpen(true);
    if (activeTab !== "details" || !focus?.hasExplicitTab) {
      navigateRecord({ tab: "details", revision: expectedRevision });
    }
  };
  const openEvidenceAction = (kind: EvidenceAddKind) => {
    setPendingEvidenceAction(kind);
    if (activeTab !== "evidence" || !focus?.hasExplicitTab) {
      navigateRecord({ tab: "evidence", revision: expectedRevision });
    }
  };

  const primaryAction = nextAction?.kind === "review" ? (
    <Button ref={headerReviewButton} label={t("recordReview")} variant="primary" isDisabled={headerBusy} onClick={openRecordReview} />
  ) : nextAction?.kind === "connect" ? (
    <Button label={nextAction.label} variant="primary" isDisabled={headerBusy} href={nextAction.href} />
  ) : evidenceAddInHeader ? (
    <Button data-create-action="true" label={t("addEvidence")} variant="primary" isDisabled={headerBusy} onClick={() => openEvidenceAction("add_item")} />
  ) : nextAction?.kind === "edit" ? (
    <Button label={t("editControl")} variant="primary" isDisabled={headerBusy} onClick={() => setEditing(control)} />
  ) : undefined;

  const addEvidenceItems = evidenceAddInHeader
    ? [
      { label: t("pinDocument"), isDisabled: headerBusy, onClick: () => openEvidenceAction("pin_doc") },
      { label: t("linkCheck"), isDisabled: headerBusy, onClick: () => openEvidenceAction("link_check") },
      { label: t("recordManualEvidence"), isDisabled: headerBusy, onClick: () => openEvidenceAction("record_manual") },
    ]
    : [];
  const controlItems = [
    ...(canChange && nextAction?.kind !== "edit"
      ? [{ label: t("editControl"), isDisabled: headerBusy, onClick: () => setEditing(control) }]
      : []),
    // An excluded control asks for no review.
    ...(canChange && nextAction?.kind !== "review" && control.applicability !== "excluded"
      ? [{ label: t("recordReview"), isDisabled: headerBusy, onClick: openRecordReview }]
      : []),
    ...(canChange
      ? [{ label: t("changeReviewInterval"), isDisabled: headerBusy, onClick: openReviewInterval }]
      : []),
  ];
  const retireItems = canRetire
    ? [{
      label: t("retireControl"),
      variant: "destructive" as const,
      isDisabled: headerBusy,
      onClick: () => {
        retireRequest.current = null;
        setRetireReason("");
        setRetireError("");
        setRetiring(control);
      },
    }]
    : [];
  // Groups: other ways to add evidence, then control actions, then Retire alone and last.
  const menuGroups: MenuItems[] = [addEvidenceItems, controlItems, retireItems];
  const menuItems: MenuItems = menuGroups
    .filter((group) => group.length > 0)
    .flatMap((group, index) => (index > 0 ? [{ type: "divider" as const }, ...group] : group));

  const retiredNotice = control.retirement ? (
    <Banner
      status="info"
      title={[
        t("retired1By2", { value: formatDate(control.retirement.retiredAt), second: control.retirement.retiredBy?.displayName ?? t("unknownMember") }),
        control.retirement.reason ? t("reason1", { value: control.retirement.reason }) : null,
      ].filter(Boolean).join(" ")}
      description={openedFrom !== undefined ? t("openedFromRevision1ShowingFinalRevision2", { value: openedFrom, second: control.revision }) : undefined}
    />
  ) : null;
  const revisionNotice = openedFrom !== undefined ? (
    <Banner
      status="warning"
      role="alert"
      title={t("theControlRevisionChanged")}
      description={t("openedFromRevision1ShowingCurrentRevision2", { value: openedFrom, second: control.revision })}
    />
  ) : null;
  const notice = retiredNotice ?? revisionNotice ?? undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={control.title}
      headingRef={detailHeading}
      status={!canChange && <StatusMark form="plain" label={control.retirement ? t("retired") : applicabilityLabel(control)} />}
      primaryAction={(
        <>
          {canChange && (
            <RecordStatusSelect
              label={t("controlApplicability")}
              value={applicabilityLabel(control)}
              isDisabled={headerBusy}
              transitions={[{
                label: control.applicability === "applicable" ? t("excludeControl") : t("markApplicable"),
                onClick: () => setEditing({
                  ...control,
                  nextApplicability: control.applicability === "applicable" ? "excluded" : "applicable",
                }),
              }]}
            />
          )}
          {primaryAction}
        </>
      )}
      secondaryActions={menuItems.length > 0 ? (
        <PageHeaderMenu label={t("moreControlActions")} items={menuItems} presentation="adaptive" />
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(activeTab), labelledBy: tabId(activeTab) }}
      plainFacts
      leadFacts={[t("owner"), t("reviewDue")]}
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
                initialApplicability={activeEditing.nextApplicability}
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
              <ReasonDialog
                title={t("retire1", { value: target.title })}
                consequence={t("thisControlLeavesActiveReadinessWorkQueuesAnd")}
                reasonLabel={t("reason")}
                reasonPlaceholder={t("optionalNoteForHistoryAndAuditTrail")}
                reasonValue={retireReason}
                onReasonChange={setRetireReason}
                isReasonOptional
                actionLabel={t("retireControl")}
                actionVariant="destructive"
                isSubmitting={retireBusy}
                error={retireError || undefined}
                returnFocusFallbackRef={detailHeading}
                onClose={() => { if (!retireBusy) setRetiring(undefined); }}
                onSubmit={() => void confirmRetire()}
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
          pendingReviewOpen={pendingReviewOpen}
          onReviewOpenHandled={handleReviewOpenHandled}
          onRecordReview={openRecordReview}
          pendingIntervalOpen={pendingIntervalOpen}
          onIntervalOpenHandled={handleIntervalOpenHandled}
          reviewInHeader={reviewInHeader}
          reviewFocusTarget={headerReviewButton}
          pendingEvidenceAction={pendingEvidenceAction}
          onEvidenceActionHandled={handleEvidenceActionHandled}
          evidenceAddInHeader={evidenceAddInHeader}
          titleInPageHeader
          tabsInPageHeader
          factsInPageHeader
          stalePins={stalePins}
          onAccessError={handleAccessError}
          onReloadControl={reloadSelectedControl}
          onRefreshControl={refreshControlQuietly}
          onControlChange={(change) => {
            // Reviews call this only after their own save, which has already refreshed the control's reads.
            setControl((current) => current && { ...current, ...change });
            if ("revision" in change) follow(change.revision);
          }}
        />
      </ControlSectionLevel>
    </Page>
  );
}
