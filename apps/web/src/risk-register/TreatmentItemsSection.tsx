import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { ControlScopeError, isControlDate, listControlRevisions, type Control } from "../controls/transport";
import { controlRegisterKeys } from "../controls/useControlRegister";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import {
  EmptyState,
  InlineFact,
  InlineFacts,
  ItemLines,
  PageFailure,
  RecordPages,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { focusFirstInvalid } from "./AcceptanceProposalForm";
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

function TreatmentItemDrawer({
  access,
  editing,
  busy,
  conflict,
  error,
  returnFocusFallbackRef,
  onOwnerAccessError,
  onControlAccessError,
  onSave,
  onReload,
  onClose,
}: {
  access: WorkspaceAccess;
  editing: RiskTreatmentItem | null;
  busy: boolean;
  conflict: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onOwnerAccessError: (failure?: ApiError) => void;
  onControlAccessError: (failure: unknown) => void;
  onSave: (input: RiskTreatmentItemInput) => void;
  onReload: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const statusOptions = (Object.entries(treatmentItemStatuses) as [RiskTreatmentItemStatus, string][]).map(
    ([value, label]) => ({ value, label }),
  );
  const initialTitle = editing?.title ?? "";
  const initialDescription = editing?.description ?? "";
  const initialOwner = editing ? (editing.ownerActive ? editing.ownerMemberId : "") : access.memberId;
  const initialDueOn = editing?.dueOn ?? "";
  const initialStatus: RiskTreatmentItemStatus = editing?.status ?? "open";
  const initialControlId = editing?.controlId ?? "";

  const [title, setTitle] = useState(initialTitle);
  const [description, setDescription] = useState(initialDescription);
  const [ownerMemberId, setOwnerMemberId] = useState(initialOwner);
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [dueOn, setDueOn] = useState(initialDueOn);
  const [status, setStatus] = useState<RiskTreatmentItemStatus>(initialStatus);
  const [pickedControl, setPickedControl] = useState<Control | null | undefined>(undefined);
  const [problem, setProblem] = useState<FieldProblem<ItemField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);
  const locked = busy || conflict;

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);

  const initialControlQuery = useQuery({
    queryKey: controlRegisterKeys.peek(access, initialControlId),
    enabled: Boolean(initialControlId),
    queryFn: ({ signal }) => listControlRevisions(access, initialControlId, null, withRequestTimeout(signal)),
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
  const controlId = pickedControl !== undefined ? (pickedControl?.id ?? "") : initialControlId;

  function clearProblem(field: ItemField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function submit() {
    if (locked) return;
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
    onSave({
      title: trimmedTitle,
      description: trimmedDescription || null,
      ownerMemberId,
      dueOn,
      status,
      controlId: controlId || null,
    });
  }

  const isDirty = title !== initialTitle
    || description !== initialDescription
    || ownerMemberId !== initialOwner
    || dueOn !== initialDueOn
    || status !== initialStatus
    || controlId !== initialControlId;

  return (
    <FormDrawer
      title={editing ? t("risks.editItem") : t("risks.addItem")}
      subtitle={editing ? t("risks.savesRevision", { revision: formatInlineCount(editing.revision + 1) }) : undefined}
      size="wide"
      submitLabel={editing ? t("risks.saveItem") : t("risks.addItem")}
      isSubmitting={busy && !conflict}
      isSubmitDisabled={conflict}
      isDirty={isDirty}
      error={conflict ? "" : serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onSubmit={submit}
      onClose={onClose}
    >
      {conflict && (
        <Banner
          status="warning"
          role="alert"
          title={t("risks.itemChanged")}
          description={error || t("risks.loadBeforeSave")}
          endContent={(
            <Button
              type="button"
              label={t("risks.loadLatestItems")}
              variant="secondary"
              isLoading={busy}
              onClick={onReload}
            />
          )}
        />
      )}
      <FormSection title={t("panelSections.basics")}>
      <TextInput
        label={t("risks.title")}
        value={title}
        onChange={(value) => { setTitle(value); clearProblem("title"); }}
        isDisabled={locked}
        status={fieldStatus(problem, "title")}
      />
      <TextArea
        label={t("risks.description")}
        value={description}
        onChange={(value) => { setDescription(value); clearProblem("description"); }}
        rows={3}
        isOptional
        isDisabled={locked}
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
        isDisabled={locked}
        knownPeople={editing?.owner ? [editing.owner] : undefined}
        status={fieldStatus(problem, "owner")}
      />
      <DateField
        label={t("risks.dueDateUtc")}
        value={toDateValue(dueOn)}
        onChange={(value) => { setDueOn(value ?? ""); clearProblem("dueOn"); }}
        isDisabled={locked}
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
        isDisabled={locked}
      />
      <ControlPicker
        access={access}
        label={t("risks.linkedControl")}
        value={pickerValue}
        onChange={(control) => setPickedControl(control)}
        onAccessError={onControlAccessError}
        isOptional
        isDisabled={locked}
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
  const [conflict, setConflict] = useState(false);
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
  const activeItems = useMemo(() => (items ?? []).filter((item) => !item.cancelledAt), [items]);
  const cancelledItems = useMemo(() => (items ?? []).filter((item) => Boolean(item.cancelledAt)), [items]);
  const isPaged = list.pageNumber > 1 || list.hasNext;
  // A page holds active and cancelled items together: with more than one page, the risk says how many are active.
  const activeCount = isPaged ? risk.treatmentItemCounts?.total : activeItems.length;
  const countOnPage = (count: number) => (isPaged ? t("risks.countOnPage", { value: formatInlineCount(count) }) : formatInlineCount(count));

  function openNew() {
    setFormError("");
    setConflict(false);
    setDrawerState({ open: true, editing: null });
  }

  function openEdit(item: RiskTreatmentItem) {
    setFormError("");
    setConflict(false);
    setDrawerState({ open: true, editing: item });
  }

  function closeDrawer() {
    if (busy) return;
    setDrawerState({ open: false });
    setConflict(false);
    setFormError("");
  }

  async function saveItem(input: RiskTreatmentItemInput) {
    if (!drawerState.open || pending.current || conflict) return;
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
        setConflict(true);
        setFormError(t("risks.loadBeforeSave"));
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

  async function reloadStale() {
    if (!drawerState.open || !drawerState.editing) return;
    const targetId = drawerState.editing.id;
    setBusy(true);
    setFormError("");
    try {
      await queryClient.refetchQueries({ queryKey, exact: true }, { throwOnError: true });
      const refreshed = queryClient.getQueryData<InfiniteData<ScopePage<RiskTreatmentItem>>>(queryKey)
        ?.pages.flatMap((page) => page.items).find((entry) => entry.id === targetId);
      setConflict(false);
      if (refreshed && !refreshed.cancelledAt) {
        setDrawerState({ open: true, editing: refreshed });
      } else {
        setDrawerState({ open: false });
      }
    } catch (failure: unknown) {
      if (failure instanceof ControlScopeError) {
        onAccessError(failure);
        return;
      }
      if (isAuthError(failure)) return;
      setFormError(t("risks.reloadItemsFailed"));
    } finally {
      setBusy(false);
    }
  }

  function renderControlLink(item: RiskTreatmentItem) {
    if (!item.controlId) return <Text color="secondary">{t("risks.none")}</Text>;
    const title = item.controlTitle ?? t("risks.control");
    if (!canOpenControls) return <Text>{title}</Text>;
    return (
      <Link
        href={controlHref(item.controlId)}
        onClick={onPeekControl ? (event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onPeekControl(item.controlId!);
        } : undefined}
      >
        {title}
      </Link>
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

  const columns: TableColumn<RiskTreatmentItem>[] = [
    {
      key: "title",
      header: t("risks.action"),
      width: proportional(2.5, { minWidth: 160 }),
      renderCell: (item) => (
        <TightStack>
          <Text>{item.title}</Text>
          {item.description && <Text color="secondary">{item.description}</Text>}
        </TightStack>
      ),
    },
    {
      key: "owner",
      header: t("risks.owner"),
      width: proportional(1.3, { minWidth: 112 }),
      renderCell: (item) => <MemberPerson person={item.owner} operator={item.ownerActive} inline />,
    },
    {
      key: "dueOn",
      header: t("risks.dueDate"),
      width: pixel(168),
      renderCell: (item) => (
        <DueText
          date={item.dueOn}
          state={item.status === "completed" ? "none" : item.overdue ? "overdue" : "due_soon"}
        />
      ),
    },
    {
      key: "status",
      header: t("risks.status"),
      width: pixel(112),
      renderCell: (item) => <LifecycleText kind="treatment_item" state={item.status} />,
    },
    {
      key: "control",
      header: t("risks.linkedControl"),
      width: proportional(1.8, { minWidth: 148 }),
      renderCell: renderControlLink,
    },
    ...(canManage ? [{
      key: "actions",
      header: "",
      width: pixel(48),
      align: "end" as const,
      renderCell: renderItemMenu,
    }] : []),
  ];

  const narrowColumns: TableColumn<RiskTreatmentItem>[] = [
    {
      key: "title",
      header: t("risks.action"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => (
        <ItemLines
          lead={item.title}
          supporting={(
            <InlineFacts>
              <InlineFact>
                <MemberPerson person={item.owner} operator={item.ownerActive} inline size="supporting" />
              </InlineFact>
              <InlineFact>
                <DueText
                  date={item.dueOn}
                  state={item.status === "completed" ? "none" : item.overdue ? "overdue" : "due_soon"}
                  size="supporting"
                />
              </InlineFact>
              <InlineFact>
                <LifecycleText kind="treatment_item" state={item.status} size="supporting" />
              </InlineFact>
            </InlineFacts>
          )}
          body={item.description || item.controlId ? (
            <Text color="secondary">
              {item.description}
              {item.description && item.controlId ? " · " : null}
              {item.controlId && (
                canOpenControls ? (
                  <Link
                    href={controlHref(item.controlId)}
                    onClick={onPeekControl ? (event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      onPeekControl(item.controlId!);
                    } : undefined}
                  >
                    {item.controlTitle ?? t("risks.control")}
                  </Link>
                ) : (
                  item.controlTitle ?? t("risks.control")
                )
              )}
            </Text>
          ) : undefined}
        />
      ),
    },
    ...(canManage ? [{
      key: "actions",
      header: "",
      width: pixel(48),
      align: "end" as const,
      renderCell: renderItemMenu,
    }] : []),
  ];

  const addAction = canManage ? (
    <Button
      label={t("risks.addItem")}
      variant="ghost"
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
        <RegisterTable<RiskTreatmentItem>
          kind="records"
          aria-labelledby="risk-treatment-items-heading"
          data={activeItems}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
        />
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
                      {t("risks.itemOwner", { person: personInSentence(item.owner ?? item.ownerMemberId, item.ownerActive) })}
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
            key={activeDrawer.editing ? `edit-${risk.id}-${activeDrawer.editing.id}-${activeDrawer.editing.revision}` : `new-${risk.id}`}
            access={access}
            editing={activeDrawer.editing}
            busy={busy}
            conflict={conflict}
            error={formError}
            returnFocusFallbackRef={headingFallbackRef}
            onOwnerAccessError={(failure) => onAccessError(failure)}
            onControlAccessError={onAccessError}
            onSave={(input) => void saveItem(input)}
            onReload={() => void reloadStale()}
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
