import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { ControlScopeError, isControlDate, listControlRevisions, type Control } from "../controls/transport";
import { controlRegisterKeys } from "../controls/useControlRegister";
import { findInPages } from "../data/findInPages";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { personInSentence } from "../program-scope/ScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import {
  EmptyState,
  InlineFact,
  InlineFacts,
  ListRow,
  PageFailure,
  RecordPages,
  Region,
  Rows,
} from "../ui/layout";
import { PersonCell } from "../ui/layout/RowFacts";
import { TextLink } from "../ui/layout/TextLink";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { focusFirstInvalid } from "../shared/formFocus";
import {
  riskRegisterKeys,
  useCancelRiskTreatmentItem,
  useCreateRiskTreatmentItem,
  useUpdateRiskTreatmentItem,
} from "./queries";
import {
  listRiskTreatmentItems,
  treatmentItemStatuses,
  type Risk,
  type RiskTreatmentItem,
  type RiskTreatmentItemInput,
  type RiskTreatmentItemStatus,
} from "./transport";

type ItemField = "title" | "description" | "owner" | "dueOn";

/** The form's fields as the item has them, or as a new item starts. */
function itemValues(item: RiskTreatmentItem | null, access: WorkspaceAccess) {
  return {
    title: item?.title ?? "",
    description: item?.description ?? "",
    ownerMemberId: item ? (item.ownerActive ? item.ownerMemberId : "") : access.memberId,
    dueOn: item?.dueOn ?? "",
    status: (item?.status ?? "open") as RiskTreatmentItemStatus,
    controlId: item?.controlId ?? "",
  };
}
type ItemValues = ReturnType<typeof itemValues>;

function TreatmentItemDrawer({
  access,
  editing,
  busy,
  error,
  returnFocusFallbackRef,
  onOwnerAccessError,
  onControlAccessError,
  onSave,
  onClose,
}: {
  access: WorkspaceAccess;
  editing: RiskTreatmentItem | null;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onOwnerAccessError: (failure?: ApiError) => void;
  onControlAccessError: (failure: unknown) => void;
  onSave: (input: RiskTreatmentItemInput) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const statusOptions = (Object.entries(treatmentItemStatuses) as [RiskTreatmentItemStatus, string][]).map(
    ([value, label]) => ({ value, label }),
  );
  const initial = itemValues(editing, access);

  const [title, setTitle] = useState(initial.title);
  const [description, setDescription] = useState(initial.description);
  const [ownerMemberId, setOwnerMemberId] = useState(initial.ownerMemberId);
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [dueOn, setDueOn] = useState(initial.dueOn);
  const [status, setStatus] = useState<RiskTreatmentItemStatus>(initial.status);
  const [pickedControl, setPickedControl] = useState<Control | null | undefined>(undefined);
  const [problem, setProblem] = useState<FieldProblem<ItemField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);

  const initialControlQuery = useQuery({
    queryKey: controlRegisterKeys.peek(access, initial.controlId),
    enabled: Boolean(initial.controlId),
    queryFn: ({ signal }) => listControlRevisions(access, initial.controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  useEffect(() => {
    if (initialControlQuery.error instanceof ControlScopeError || isAuthError(initialControlQuery.error)) {
      onControlAccessError(initialControlQuery.error);
    }
  }, [initialControlQuery.error, onControlAccessError]);

  const fallbackInitialControl: NamedControl | null = editing?.controlId && editing.controlTitle
    ? { id: editing.controlId, title: editing.controlTitle }
    : null;
  const resolvedInitialControl: NamedControl | null = initialControlQuery.data?.revisions[0] ?? fallbackInitialControl;
  const pickerValue: NamedControl | null = pickedControl !== undefined ? pickedControl : resolvedInitialControl;
  const controlId = pickedControl !== undefined ? (pickedControl?.id ?? "") : initial.controlId;

  function clearProblem(field: ItemField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  const changedFields: SavedField<ItemValues>[] = [
    { key: "title", label: t("risks.title"), show: (shown) => shown.title },
    { key: "description", label: t("risks.description"), show: (shown) => shown.description || t("risks.notSet") },
    {
      key: "ownerMemberId", label: t("risks.owner"),
      show: (shown) => (editing?.owner?.id === shown.ownerMemberId ? <Person person={editing.owner} inline /> : null),
    },
    { key: "dueOn", label: t("risks.dueDateUtc"), show: (shown) => (shown.dueOn ? <DateText value={shown.dueOn} /> : t("risks.notSet")) },
    { key: "status", label: t("risks.status"), show: (shown) => treatmentItemStatuses[shown.status] },
    {
      key: "controlId", label: t("risks.linkedControl"),
      show: (shown) => {
        if (!shown.controlId) return t("risks.notSet");
        return shown.controlId === editing?.controlId ? editing.controlTitle : pickerValue?.title;
      },
    },
  ];
  const newer = useNewerRecord<ItemValues>({
    record: editing ?? undefined,
    valuesOf: () => initial,
    draft: { title, description, ownerMemberId, dueOn, status, controlId },
    fields: changedFields,
    apply: (merged) => {
      setTitle(merged.title);
      setDescription(merged.description);
      setOwnerMemberId(merged.ownerMemberId);
      setDueOn(merged.dueOn);
      setStatus(merged.status);
      if (merged.controlId === initial.controlId) setPickedControl(undefined);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

  function submit() {
    if (busy) return;
    const trimmedTitle = trimProgramText(title);
    const trimmedDescription = trimProgramText(description);
    const keptDefaultOwner = editing
      ? editing.ownerActive && editing.ownerMemberId === ownerMemberId
      : ownerMemberId === access.memberId;
    const validOwner = keptDefaultOwner || owners.has(ownerMemberId);

    if (!trimmedTitle || trimmedTitle.includes("\0") || codePointLength(trimmedTitle) > TITLE_MAX) {
      setProblem({ field: "title", message: t("risks.invalidTitle", { limit: formatInlineCount(TITLE_MAX) }) });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (trimmedDescription.includes("\0") || codePointLength(trimmedDescription) > TEXT_MAX) {
      setProblem({ field: "description", message: t("risks.invalidDescription", { limit: formatNumber(TEXT_MAX) }) });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (!validOwner || !ownerMemberId) {
      setProblem({ field: "owner", message: t("risks.chooseOperator") });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (!isControlDate(dueOn)) {
      setProblem({ field: "dueOn", message: t("risks.chooseDueDate") });
      setFocusInvalid((count) => count + 1);
      return;
    }

    setProblem(null);
    serverError.submitted();
    newer.onSave();
    onSave({
      title: trimmedTitle,
      description: trimmedDescription || null,
      ownerMemberId,
      dueOn,
      status,
      controlId: controlId || null,
    });
  }

  const isDirty = title !== initial.title
    || description !== initial.description
    || ownerMemberId !== initial.ownerMemberId
    || dueOn !== initial.dueOn
    || status !== initial.status
    || controlId !== initial.controlId;

  return (
    <FormDrawer
      title={editing ? t("risks.editItem") : t("risks.addItem")}
      subtitle={editing ? t("risks.savesRevision", { revision: formatInlineCount(editing.revision + 1) }) : undefined}
      size="wide"
      submitLabel={editing ? t("risks.saveItem") : t("risks.addItem")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onSubmit={submit}
      onClose={onClose}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection title={t("panelSections.basics")}>
      <TextInput
        label={t("risks.title")}
        value={title}
        onChange={(value) => { setTitle(value); clearProblem("title"); }}
        isDisabled={busy}
        status={fieldStatus(problem, "title")}
      />
      <TextArea
        label={t("risks.description")}
        value={description}
        onChange={(value) => { setDescription(value); clearProblem("description"); }}
        rows={3}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "description")}
      />
      </FormSection>
      <FormSection title={t("panelSections.plan")}>
      <FieldPair>
      <PersonPicker
        access={access}
        role="operator"
        label={t("risks.owner")}
        value={ownerMemberId}
        onChange={(value) => { setOwnerMemberId(value); clearProblem("owner"); }}
        onReturnedIdsChange={setOwners}
        onAuthFailure={onOwnerAccessError}
        isDisabled={busy}
        knownPeople={editing?.owner ? [editing.owner] : undefined}
        status={fieldStatus(problem, "owner")}
      />
      <DateField
        label={t("risks.dueDateUtc")}
        value={toDateValue(dueOn)}
        onChange={(value) => { setDueOn(value ?? ""); clearProblem("dueOn"); }}
        isDisabled={busy}
        status={fieldStatus(problem, "dueOn")}
      />
      </FieldPair>
      <Selector
        label={t("risks.status")}
        options={statusOptions}
        value={status}
        onChange={(value) => {
          if (value === "open" || value === "in_progress" || value === "completed") {
            setStatus(value);
          }
        }}
        isDisabled={busy}
      />
      <ControlPicker
        access={access}
        label={t("risks.linkedControl")}
        value={pickerValue}
        onChange={(control) => setPickedControl(control)}
        onAccessError={onControlAccessError}
        isOptional
        isDisabled={busy}
      />
      </FormSection>
    </FormDrawer>
  );
}

/**
 * Risk treatment plan items region on the full risk record page (ISO/IEC 27001:2022 6.1.3 / 8.3).
 * Renders EmptyState directly when no active items exist, uses searchable ControlPicker in the drawer,
 * supports cancelling items with an audit trail in Cancelled items, and opens linked controls in a peek.
 */
export default function TreatmentItemsSection({
  access,
  risk,
  onAccessError,
  onPeekControl,
}: {
  access: WorkspaceAccess;
  risk: Risk;
  onAccessError: (failure: unknown) => void;
  onPeekControl?: (controlId: string) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const isClosed = Boolean(risk.closure);
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES) && !isClosed;
  const canOpenControls = !lacksViewCapability(access, "controls");
  const toast = useActionToast();
  const [drawerState, setDrawerState] = useState<{ open: true; editing: RiskTreatmentItem | null } | { open: false }>({
    open: false,
  });
  const [cancelling, setCancelling] = useState<RiskTreatmentItem | null>(null);
  const [cancelError, setCancelError] = useState("");
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState("");
  const pending = useRef(false);
  const createRequests = useRef(new Map<string, string>());
  const cancelRequests = useRef(new Map<string, string>());
  const controllerRef = useRef<AbortController | null>(null);
  const headingFallbackRef = useRef<HTMLElement | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    headingFallbackRef.current = document.getElementById("risk-treatment-items-heading");
  }, []);

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const queryKey = riskRegisterKeys.treatmentItems(access, risk.id);
  const read = useCallback(async (before: string | null, signal: AbortSignal): Promise<ScopePage<RiskTreatmentItem>> => {
    const { items, nextAfter } = await listRiskTreatmentItems(access, risk.id, before, signal);
    return { items, nextBefore: nextAfter };
  }, [access, risk.id]);
  // The API lists items by due date, so a page keeps the order the server sent.
  const list = usePagedRecordsQuery(queryKey, read, onAccessError, { numbered: true, serverOrder: true });

  const createMutation = useCreateRiskTreatmentItem(access, risk.id);
  const updateMutation = useUpdateRiskTreatmentItem(access, risk.id);
  const cancelMutation = useCancelRiskTreatmentItem(access, risk.id);

  const items = list.page?.items;
  // What still waits leads the page; the finished items follow, each part in the server's order.
  const activeItems = useMemo(() => {
    const active = (items ?? []).filter((item) => !item.cancelledAt);
    return [...active.filter((item) => item.status !== "completed"), ...active.filter((item) => item.status === "completed")];
  }, [items]);
  const cancelledItems = useMemo(() => (items ?? []).filter((item) => Boolean(item.cancelledAt)), [items]);
  const isPaged = list.pageNumber > 1 || list.hasNext;
  // A page holds active and cancelled items together: with more than one page, the risk says how many are active.
  const activeCount = isPaged ? risk.treatmentItemCounts?.total : activeItems.length;
  const countOnPage = (count: number) => (isPaged ? t("risks.countOnPage", { value: formatInlineCount(count) }) : formatInlineCount(count));

  function openNew() {
    setFormError("");
    setDrawerState({ open: true, editing: null });
  }

  function openEdit(item: RiskTreatmentItem) {
    setFormError("");
    setDrawerState({ open: true, editing: item });
  }

  function closeDrawer() {
    if (busy) return;
    setDrawerState({ open: false });
    setFormError("");
  }

  async function saveItem(input: RiskTreatmentItemInput) {
    if (!drawerState.open || pending.current) return;
    const editing = drawerState.editing;
    const controller = new AbortController();
    controllerRef.current = controller;
    pending.current = true;
    setBusy(true);
    setFormError("");

    const key = editing ? null : JSON.stringify(input);
    const requestId = key ? (createRequests.current.get(key) ?? createRequestId()) : "";
    if (key) createRequests.current.set(key, requestId);

    try {
      if (editing) {
        await updateMutation.mutateAsync({
          itemId: editing.id,
          expectedRevision: editing.revision,
          input,
          signal: withRequestTimeout(controller.signal),
        });
        if (controller.signal.aborted) return;
        setDrawerState({ open: false });
        toast.done(t("risks.itemUpdated"));
      } else {
        const created = await createMutation.mutateAsync({
          input,
          requestId,
          signal: withRequestTimeout(controller.signal),
        });
        if (controller.signal.aborted) return;
        // The pages are read again and the list shows the one that holds the new item, when the pages read tell.
        list.remember(created.item);
        if (key) createRequests.current.delete(key);
        setDrawerState({ open: false });
        toast.done(t("risks.itemAdded"));
      }
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError) {
        onAccessError(failure);
        return;
      }
      if (isAuthError(failure)) return;
      const code = apiErrorCode(failure);
      if (editing && code === "revision_changed") {
        const latest = await findInPages((before) => read(before, withRequestTimeout(controller.signal)), (item) => item.id === editing.id)
          .catch(rereadFailure(onAccessError));
        if (controller.signal.aborted || latest === null) return;
        void queryClient.invalidateQueries({ queryKey, exact: true });
        if (latest?.cancelledAt) setFormError(t("risks.alreadyCancelled"));
        else if (latest && latest.revision > editing.revision) setDrawerState({ open: true, editing: latest });
        else setFormError(t("risks.saveItemFailed"));
      } else if (code === "risk_closed") {
        setFormError(t("risks.closedBeforeEdit"));
      } else if (code === "item_already_cancelled") {
        setFormError(t("risks.alreadyCancelled"));
      } else if (code === "request_id_reused") {
        if (key) createRequests.current.delete(key);
        setFormError(t("risks.itemConflict"));
      } else {
        setFormError(t("risks.saveItemFailed"));
      }
    } finally {
      pending.current = false;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function confirmCancel(item: RiskTreatmentItem) {
    if (!canManage || pending.current) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    pending.current = true;
    setBusy(true);
    setCancelError("");
    const requestKey = `${item.id}:${item.revision}`;
    const requestId = cancelRequests.current.get(requestKey) ?? createRequestId();
    cancelRequests.current.set(requestKey, requestId);
    try {
      await cancelMutation.mutateAsync({
        itemId: item.id,
        expectedRevision: item.revision,
        requestId,
        signal: withRequestTimeout(controller.signal),
      });
      if (controller.signal.aborted) return;
      cancelRequests.current.delete(requestKey);
      setCancelling(null);
      toast.done(t("risks.cancelled"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError) {
        onAccessError(failure);
        return;
      }
      if (isAuthError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "item_already_cancelled") {
        cancelRequests.current.delete(requestKey);
        setCancelling(null);
        void queryClient.invalidateQueries({ queryKey, exact: true });
        toast.done(t("risks.itemAlreadyCancelled"));
      } else if (code === "revision_changed") {
        cancelRequests.current.delete(requestKey);
        void queryClient.invalidateQueries({ queryKey, exact: true });
        setCancelError(t("risks.changedBeforeCancel"));
      } else if (code === "risk_closed") {
        setCancelError(t("risks.closedBeforeCancel"));
      } else if (code === "request_id_reused") {
        cancelRequests.current.delete(requestKey);
        setCancelError(t("risks.cancelConflict"));
      } else {
        setCancelError(t("risks.cancelFailed"));
      }
    } finally {
      pending.current = false;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const ownerWords = (item: RiskTreatmentItem) =>
    t("risks.itemOwner", { person: personInSentence(item.owner ?? item.ownerMemberId, item.ownerActive) });

  function renderControlLink(item: RiskTreatmentItem) {
    if (!item.controlId) return null;
    const title = item.controlTitle ?? t("risks.control");
    if (!canOpenControls) return <Text>{title}</Text>;
    return (
      <TextLink
        type="supporting"
        href={controlHref(item.controlId)}
        onClick={onPeekControl ? (event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onPeekControl(item.controlId!);
        } : undefined}
      >
        {title}
      </TextLink>
    );
  }

  function renderItemMenu(item: RiskTreatmentItem) {
    return (
      <MoreMenu
        label={t("risks.moreItemActions", { title: item.title })}
        alignment="end"
        isDisabled={busy}
        items={[
          { label: t("risks.edit"), onClick: () => openEdit(item) },
          {
            label: t("risks.cancelItem"),
            variant: "destructive",
            onClick: () => {
              setCancelError("");
              setCancelling(item);
            },
          },
        ]}
      />
    );
  }

  const addAction = canManage ? (
    <Button
      label={t("risks.addItem")}
      variant="secondary"
      isDisabled={busy || drawerState.open}
      onClick={(event) => {
        event.currentTarget.focus();
        openNew();
      }}
    />
  ) : undefined;

  return (
    <Region
      title={t("risks.items")}
      headingId="risk-treatment-items-heading"
      isFocusTarget
      meta={list.page ? (activeCount === undefined ? countOnPage(activeItems.length) : formatInlineCount(activeCount)) : undefined}
      actions={addAction}
    >
      {!list.page ? (
        list.status === "loading" ? (
          <RegionSkeleton label={t("risks.loadingItems")} rows={2} />
        ) : list.status === "error" ? (
          <PageFailure
            kind="load"
            title={t("risks.itemsFailed")}
            onRetry={() => list.load()}
            isRetrying={list.busy}
          />
        ) : null
      ) : activeItems.length === 0 ? (
        activeCount === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={canManage
              ? t("risks.addItemHint")
              : t("risks.noItemsHint")}
          >
            {t("risks.noItems")}
          </EmptyState>
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("risks.findItemsHint")}
          >
            {t("risks.noActiveItems")}
          </EmptyState>
        )
      ) : (
        <Rows aria-labelledby="risk-treatment-items-heading">
          {activeItems.map((item) => (
            <ListRow
              key={item.id}
              wrapMeta
              title={item.title}
              onActivate={canManage && !busy ? () => openEdit(item) : undefined}
              activateHint={t("risks.editItem")}
              status={<LifecycleText kind="treatment_item" state={item.status} />}
              meta={(
                <InlineFacts>
                  <InlineFact>
                    {item.completedAt
                      ? <DateText value={item.completedAt} />
                      : (
                        <DueText
                          date={item.dueOn}
                          state={item.overdue ? "overdue" : "due_soon"}
                          size="supporting"
                        />
                      )}
                  </InlineFact>
                  <InlineFact>
                    {item.owner
                      ? <PersonCell person={item.owner} label={ownerWords(item)} />
                      : ownerWords(item)}
                  </InlineFact>
                  {item.controlId && <InlineFact>{renderControlLink(item)}</InlineFact>}
                </InlineFacts>
              )}
              body={item.description ? <Text color="secondary">{item.description}</Text> : undefined}
              menu={canManage ? renderItemMenu(item) : undefined}
            />
          ))}
        </Rows>
      )}
      {cancelledItems.length > 0 && (
        <Region title={t("risks.cancelledItems")} level={3} meta={countOnPage(cancelledItems.length)}>
          <Rows aria-label={t("risks.cancelledTreatmentItems")}>
            {cancelledItems.map((item) => (
              <ListItem
                key={item.id}
                label={item.title}
                description={(
                  <InlineFacts>
                    <InlineFact>
                      {ownerWords(item)}
                    </InlineFact>
                    <InlineFact>
                      {t("risks.cancelledBy", { person: personInSentence(item.cancelledBy ?? item.cancelledByMemberId ?? "") })}{" "}
                      {item.cancelledAt && <DateText value={item.cancelledAt} withTime />}
                    </InlineFact>
                  </InlineFacts>
                )}
              />
            ))}
          </Rows>
        </Region>
      )}
      <RecordPages label={t("risks.itemPages")} page={list.pageNumber} hasMore={list.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={items?.length ?? 0}
        isDisabled={busy || drawerState.open || list.busy} onChange={list.goTo}
        failure={list.pageFailed
          ? { title: t("risks.moreItemsFailed"), onRetry: list.retryPage, isRetrying: list.busy }
          : undefined} />
      <OverlayPresence value={drawerState.open ? drawerState : null}>
        {(activeDrawer) => (
          <TreatmentItemDrawer
            key={activeDrawer.editing ? `edit-${risk.id}-${activeDrawer.editing.id}` : `new-${risk.id}`}
            access={access}
            editing={activeDrawer.editing}
            busy={busy}
            error={formError}
            returnFocusFallbackRef={headingFallbackRef}
            onOwnerAccessError={(failure) => onAccessError(failure)}
            onControlAccessError={onAccessError}
            onSave={(input) => void saveItem(input)}
            onClose={closeDrawer}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManage ? cancelling : null}>
        {(activeCancelling) => (
          <ConfirmDialog
            isOpen
            onClose={() => { if (!busy) { setCancelling(null); setCancelError(""); } }}
            title={t("risks.cancelQuestion", { title: activeCancelling.title })}
            description={t("risks.cancelEffect")}
            error={cancelError || undefined}
            actionLabel={cancelError ? t("risks.retryCancellation") : t("risks.cancelItem")}
            cancelLabel={t("risks.keepItem")}
            isBusy={busy}
            returnFocusFallbackRef={headingFallbackRef}
            onConfirm={() => void confirmCancel(activeCancelling)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
