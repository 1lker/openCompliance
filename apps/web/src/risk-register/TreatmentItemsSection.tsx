import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { drainWorkspaceControls } from "../controls/controlChoices";
import { controlHref } from "../controls/links";
import { isControlDate } from "../controls/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import { Actions, InlineFact, InlineFacts, ItemLines, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { focusFirstInvalid } from "./AcceptanceProposalForm";
import {
  riskRegisterKeys,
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

const STATUS_OPTIONS = (Object.entries(treatmentItemStatuses) as [RiskTreatmentItemStatus, string][]).map(
  ([value, label]) => ({ value, label }),
);

function TreatmentItemDrawer({
  access,
  editing,
  busy,
  conflict,
  error,
  returnFocusFallbackRef,
  onOwnerAccessError,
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
  onSave: (input: RiskTreatmentItemInput) => void;
  onReload: () => void;
  onClose: () => void;
}) {
  const initialTitle = editing?.title ?? "";
  const initialDescription = editing?.description ?? "";
  const initialOwner = editing?.ownerActive ? editing.ownerMemberId : "";
  const initialDueOn = editing?.dueOn ?? "";
  const initialStatus: RiskTreatmentItemStatus = editing?.status ?? "open";
  const initialControlId = editing?.controlId ?? "";

  const [title, setTitle] = useState(initialTitle);
  const [description, setDescription] = useState(initialDescription);
  const [ownerMemberId, setOwnerMemberId] = useState(initialOwner);
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [dueOn, setDueOn] = useState(initialDueOn);
  const [status, setStatus] = useState<RiskTreatmentItemStatus>(initialStatus);
  const [controlId, setControlId] = useState(initialControlId);
  const [problem, setProblem] = useState<FieldProblem<ItemField> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);
  const locked = busy || conflict;

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);

  const controlsQuery = useQuery({
    queryKey: riskRegisterKeys.controlChoices(access),
    queryFn: ({ signal }) => drainWorkspaceControls(access, signal),
  });

  const controlOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const control of controlsQuery.data ?? []) {
      map.set(control.id, { value: control.id, label: control.title });
    }
    if (editing?.controlId && !map.has(editing.controlId)) {
      map.set(editing.controlId, {
        value: editing.controlId,
        label: editing.controlTitle ?? "Unavailable control",
      });
    }
    return [...map.values()];
  }, [controlsQuery.data, editing?.controlId, editing?.controlTitle]);

  function clearProblem(field: ItemField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function submit() {
    if (locked) return;
    const trimmedTitle = trimProgramText(title);
    const trimmedDescription = trimProgramText(description);
    const currentOwner = editing?.ownerActive && editing.ownerMemberId === ownerMemberId;
    const validOwner = currentOwner || owners.has(ownerMemberId);

    if (!trimmedTitle || trimmedTitle.includes("\0") || codePointLength(trimmedTitle) > TITLE_MAX) {
      setProblem({ field: "title", message: `Enter a title of up to ${TITLE_MAX} characters.` });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (trimmedDescription.includes("\0") || codePointLength(trimmedDescription) > TEXT_MAX) {
      setProblem({ field: "description", message: `Enter a description of up to ${TEXT_MAX.toLocaleString("en-US")} characters.` });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (!validOwner || !ownerMemberId) {
      setProblem({ field: "owner", message: "Choose an active operator as the owner." });
      setFocusInvalid((count) => count + 1);
      return;
    }
    if (!isControlDate(dueOn)) {
      setProblem({ field: "dueOn", message: "Choose a due date (UTC)." });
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
      title={editing ? "Edit treatment item" : "Add treatment item"}
      subtitle={editing ? `Saves revision ${editing.revision + 1}` : "Record an action in this risk's treatment plan."}
      submitLabel={editing ? "Save treatment item" : "Add treatment item"}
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
          title="This treatment item changed."
          description={error || "Load the latest treatment items before saving your changes."}
          endContent={(
            <Button
              type="button"
              label="Load latest items"
              variant="secondary"
              isLoading={busy}
              onClick={onReload}
            />
          )}
        />
      )}
      <TextInput
        label="Title"
        value={title}
        onChange={(value) => { setTitle(value); clearProblem("title"); }}
        isDisabled={locked}
        status={fieldStatus(problem, "title")}
      />
      <TextArea
        label="Description"
        value={description}
        onChange={(value) => { setDescription(value); clearProblem("description"); }}
        rows={3}
        isOptional
        isDisabled={locked}
        status={fieldStatus(problem, "description")}
      />
      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        value={ownerMemberId}
        onChange={(value) => { setOwnerMemberId(value); clearProblem("owner"); }}
        onReturnedIdsChange={setOwners}
        onAuthFailure={onOwnerAccessError}
        isDisabled={locked}
        knownPeople={editing?.owner ? [editing.owner] : undefined}
        status={fieldStatus(problem, "owner")}
      />
      <DateField
        label="Due date (UTC)"
        value={toDateValue(dueOn)}
        onChange={(value) => { setDueOn(value ?? ""); clearProblem("dueOn"); }}
        isDisabled={locked}
        status={fieldStatus(problem, "dueOn")}
      />
      <Selector
        label="Status"
        options={STATUS_OPTIONS}
        value={status}
        onChange={(value) => {
          if (value === "open" || value === "in_progress" || value === "completed") {
            setStatus(value);
          }
        }}
        isDisabled={locked}
      />
      <Selector
        label="Linked control"
        placeholder={controlsQuery.isPending ? "Loading controls…" : "No linked control"}
        options={controlOptions}
        value={controlId || null}
        onChange={(value) => setControlId(value ?? "")}
        hasClear
        isOptional
        isDisabled={locked}
      />
    </FormDrawer>
  );
}

/**
 * Risk treatment plan items region on the full risk record page (ISO/IEC 27001:2022 6.1.3 / 8.3).
 * Uses `RegisterTable kind="records"` with `narrowColumns`, `Person`, `DueText`, `LifecycleText`,
 * and a `FormDrawer` with optimistic concurrency (`expectedRevision`) on edit.
 */
export default function TreatmentItemsSection({
  access,
  risk,
  onAccessError,
}: {
  access: WorkspaceAccess;
  risk: Risk;
  onAccessError: (failure: unknown) => void;
}) {
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES);
  const canOpenControls = !lacksViewCapability(access, "controls");
  const toast = useActionToast();
  const [drawerState, setDrawerState] = useState<{ open: true; editing: RiskTreatmentItem | null } | { open: false }>({
    open: false,
  });
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [formError, setFormError] = useState("");
  const pending = useRef(false);
  const createRequests = useRef(new Map<string, string>());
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

  const query = useInfiniteQuery({
    queryKey: riskRegisterKeys.treatmentItems(access, risk.id),
    queryFn: ({ pageParam, signal }) => listRiskTreatmentItems(access, risk.id, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.nextAfter,
  });

  const queryError = query.error;
  useEffect(() => {
    if (isAuthError(queryError)) {
      onAccessError(queryError);
    }
  }, [queryError, onAccessError]);

  const createMutation = useCreateRiskTreatmentItem(access, risk.id);
  const updateMutation = useUpdateRiskTreatmentItem(access, risk.id);

  const items = useMemo(
    () => query.data?.pages.flatMap((page) => page.items) ?? [],
    [query.data],
  );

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
        toast.done("Treatment item updated.");
      } else {
        await createMutation.mutateAsync({
          input,
          requestId,
          signal: withRequestTimeout(controller.signal),
        });
        if (controller.signal.aborted) return;
        if (key) createRequests.current.delete(key);
        setDrawerState({ open: false });
        toast.done("Treatment item added.");
      }
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessError(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (editing && code === "revision_changed") {
        setConflict(true);
        setFormError("Load the latest treatment items before saving your changes.");
      } else if (code === "request_id_reused") {
        if (key) createRequests.current.delete(key);
        setFormError("This request conflicted with an earlier treatment item. Try saving again.");
      } else {
        setFormError("Could not save the treatment item. Try again.");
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
      const result = await query.refetch({ throwOnError: true });
      const refreshed = result.data?.pages.flatMap((page) => page.items).find((entry) => entry.id === targetId);
      setConflict(false);
      if (refreshed) {
        setDrawerState({ open: true, editing: refreshed });
      } else {
        setDrawerState({ open: false });
      }
    } catch (failure: unknown) {
      if (isAuthError(failure)) {
        onAccessError(failure);
        return;
      }
      setFormError("Could not reload the latest treatment items. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const columns: TableColumn<RiskTreatmentItem>[] = [
    {
      key: "title",
      header: "Action",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <Text weight="semibold">{item.title}</Text>
          {item.description && <Text color="secondary">{item.description}</Text>}
        </TightStack>
      ),
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (item) => <MemberPerson person={item.owner} operator={item.ownerActive} inline />,
    },
    {
      key: "dueOn",
      header: "Due date",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => (
        <DueText
          date={item.dueOn}
          state={item.status === "completed" ? "none" : item.overdue ? "overdue" : "due_soon"}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: pixel(120),
      renderCell: (item) => <LifecycleText kind="treatment_item" state={item.status} />,
    },
    {
      key: "control",
      header: "Linked control",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (item) => item.controlId ? (
        canOpenControls ? (
          <Link href={controlHref(item.controlId)} hasUnderline>
            {item.controlTitle ?? "Control"}
          </Link>
        ) : (
          <Text>{item.controlTitle ?? "Control"}</Text>
        )
      ) : (
        <Text color="secondary">None</Text>
      ),
    },
    ...(canManage ? [{
      key: "actions",
      header: "Actions",
      width: pixel(96),
      align: "end" as const,
      renderCell: (item: RiskTreatmentItem) => (
        <Button
          label="Edit"
          aria-label={`Edit ${item.title}`}
          variant="ghost"
          isDisabled={busy}
          onClick={(event) => {
            event.currentTarget.focus();
            openEdit(item);
          }}
        />
      ),
    }] : []),
  ];

  const narrowColumns: TableColumn<RiskTreatmentItem>[] = [
    {
      key: "title",
      header: "Action",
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
                  <Link href={controlHref(item.controlId)} hasUnderline>
                    {item.controlTitle ?? "Control"}
                  </Link>
                ) : (
                  item.controlTitle ?? "Control"
                )
              )}
            </Text>
          ) : undefined}
        />
      ),
    },
    ...(canManage ? [{
      key: "actions",
      header: "Actions",
      width: pixel(104),
      align: "end" as const,
      renderCell: (item: RiskTreatmentItem) => (
        <Button
          label="Edit"
          aria-label={`Edit ${item.title}`}
          variant="ghost"
          isDisabled={busy}
          onClick={(event) => {
            event.currentTarget.focus();
            openEdit(item);
          }}
        />
      ),
    }] : []),
  ];

  const addAction = canManage ? (
    <Button
      label="Add treatment item"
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
      title="Treatment plan items"
      headingId="risk-treatment-items-heading"
      isFocusTarget
      meta={query.data ? String(items.length) : undefined}
      description="Actionable treatment tasks with owner, due date and completion status."
      actions={addAction}
    >
      {query.isPending && !query.data ? (
        <RegionSkeleton label="Loading treatment plan items" rows={2} />
      ) : query.isError && !query.data ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load treatment plan items."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
        />
      ) : (
        <>
          <RegisterTable<RiskTreatmentItem>
            kind="records"
            aria-labelledby="risk-treatment-items-heading"
            data={items}
            idKey="id"
            columns={columns}
            narrowColumns={narrowColumns}
            emptyState={(
              <EmptyState
                isCompact
                headingLevel={3}
                title="No treatment plan items yet"
                description={canManage
                  ? "Add a treatment item to assign an owner, due date and target control for this risk."
                  : "No treatment plan items have been recorded for this risk."}
              />
            )}
          />
          {query.hasNextPage && (
            <Actions stretchBelow="narrow">
              <Button
                label="Load more treatment items"
                variant="secondary"
                isLoading={query.isFetchingNextPage}
                onClick={() => void query.fetchNextPage()}
              />
            </Actions>
          )}
        </>
      )}
      {drawerState.open && (
        <TreatmentItemDrawer
          key={drawerState.editing ? `edit-${risk.id}-${drawerState.editing.id}-${drawerState.editing.revision}` : `new-${risk.id}`}
          access={access}
          editing={drawerState.editing}
          busy={busy}
          conflict={conflict}
          error={formError}
          returnFocusFallbackRef={headingFallbackRef}
          onOwnerAccessError={(failure) => onAccessError(failure)}
          onSave={(input) => void saveItem(input)}
          onReload={() => void reloadStale()}
          onClose={closeDrawer}
        />
      )}
    </Region>
  );
}
