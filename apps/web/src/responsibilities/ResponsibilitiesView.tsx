import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { AssignmentRole } from "../assignment-members/transport";
import { setupChecklistKeys } from "../home/setupChecklist";
import { handOverWork } from "../members/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { RESPONSIBILITY_NAME_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineRow, ItemLines, Page, PageFailure, Region, RegisterTable, RowHoverActions } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { Person, personName, type PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  readOpenItems,
  readResponsibilities,
  responsibilityKeys,
  updateResponsibility,
  type ProgramResponsibility,
  type Responsibilities,
  type ResponsibilityChange,
  type ResponsibilityOpenItem,
} from "./transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { PageUnavailable } from "../routes/ViewUnavailable";

const NO_HOLDER = "No holder";
/** Members who may hold a responsibility: the team's own people, not outside auditors or testers. */
const HOLDER_ROLES: readonly AssignmentRole[] = ["operator", "participant"];

type Task =
  | { kind: "edit"; responsibility: ProgramResponsibility; error?: string }
  | { kind: "clear"; responsibility: ProgramResponsibility; error?: string }
  | {
    kind: "move";
    responsibility: ProgramResponsibility;
    from: PersonRecord;
    to: PersonRecord;
    items: ResponsibilityOpenItem[];
    error?: string;
  };

function itemsSentence(items: readonly ResponsibilityOpenItem[]) {
  const controls = items.filter((item) => item.kind === "control").length;
  const requests = items.length - controls;
  const parts = [
    controls > 0 ? `${controls} ${controls === 1 ? "control" : "controls"}` : "",
    requests > 0 ? `${requests} open evidence ${requests === 1 ? "request" : "requests"}` : "",
  ].filter(Boolean);
  return parts.join(" and ");
}

/** What one change did, in words. */
function changeText(change: ResponsibilityChange) {
  if (!change.holderChanged) return "Name or description changed";
  if (change.holder && change.previousHolder) {
    return `${personName(change.holder)} took over from ${personName(change.previousHolder)}`;
  }
  if (change.holder) return `${personName(change.holder)} named holder`;
  return change.previousHolder ? `Holder removed (was ${personName(change.previousHolder)})` : "Holder removed";
}

export default function ResponsibilitiesView({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = responsibilityKeys.list(access);
  const query = useQuery({ queryKey: key, queryFn: ({ signal }) => readResponsibilities(access, signal) });
  const [task, setTask] = useState<Task>();
  const [busy, setBusy] = useState(false);
  // Moving open items is the member handover, which only members who manage members may run.
  const canMove = !lacksViewCapability(access, "members");

  function stored(saved: ProgramResponsibility) {
    queryClient.setQueryData<Responsibilities>(key, (current) => current && {
      ...current,
      responsibilities: current.responsibilities.map((entry) => (entry.key === saved.key ? saved : entry)),
    });
    void queryClient.invalidateQueries({ queryKey: key, exact: true });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  async function saveHolder(responsibility: ProgramResponsibility, memberId: string, requestId: string) {
    const previous = responsibility.holder;
    const saved = await updateResponsibility(
      access,
      responsibility,
      { name: responsibility.name, description: responsibility.description, holderMemberId: memberId },
      requestId,
      withRequestTimeout(),
    );
    stored(saved.responsibility);
    const next = saved.responsibility.holder;
    if (!previous || !next || !canMove) return;
    try {
      const items = await readOpenItems(access, responsibility.key, previous.id, withRequestTimeout());
      if (items.length > 0) setTask({ kind: "move", responsibility: saved.responsibility, from: previous, to: next, items });
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAccessChange(failure);
    }
  }

  async function run(work: () => Promise<void>, failed: string) {
    if (busy || !task) return;
    setBusy(true);
    try {
      await work();
      setTask(undefined);
    } catch (failure: unknown) {
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      setTask((current) => current && { ...current, error: failed });
    } finally {
      setBusy(false);
    }
  }

  function moveItems(active: Extract<Task, { kind: "move" }>) {
    void run(async () => {
      const outcome = await handOverWork(
        access,
        active.from.id,
        `${active.responsibility.name} handed over to ${personName(active.to)}`,
        active.items.map((item) => ({
          kind: item.kind === "control" ? "control" : "evidence_request",
          id: item.id,
          ...(item.parentId ? { parentId: item.parentId } : {}),
          ownerMemberId: active.to.id,
        })),
        null,
        createRequestId("responsibility-move"),
        withRequestTimeout(),
      );
      const moved = outcome.handedOver.length;
      toast.done(outcome.skipped.length > 0
        ? `Moved ${moved} of ${active.items.length} items to ${personName(active.to)}. The rest stay with ${personName(active.from)}.`
        : `Moved ${moved} ${moved === 1 ? "item" : "items"} to ${personName(active.to)}.`);
    }, "Could not move the open items. Try again.");
  }

  if (query.isPending) return <WorkspacePending view="responsibilities" />;
  if (!query.data && isScopeFailure(query.error)) {
    return (
      <Page type="settings">
        <PageUnavailable />
      </Page>
    );
  }
  if (!query.data) {
    return (
      <Page type="settings">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load responsibilities"
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }
  const { responsibilities, history } = query.data;
  const names = new Map(responsibilities.map((entry) => [entry.key, entry.name]));

  const holder = (entry: ProgramResponsibility) => (
    <OwnerField
      access={access}
      owner={entry.holder ?? null}
      canChange
      label="Holder"
      emptyLabel={NO_HOLDER}
      roles={HOLDER_ROLES}
      onSave={(memberId, requestId) => saveHolder(entry, memberId, requestId)}
      onReload={() => void query.refetch()}
      onAuthFailure={onAccessChange}
    />
  );
  const menu = (entry: ProgramResponsibility) => (
    <RowHoverActions>
      <MoreMenu
        alignment="end"
        label={`Actions for ${entry.name}`}
        items={[
          { label: "Edit name and description", onClick: () => setTask({ kind: "edit", responsibility: entry }) },
          ...(entry.holder
            ? [{ label: "Remove holder", variant: "destructive" as const, onClick: () => setTask({ kind: "clear", responsibility: entry }) }]
            : []),
        ]}
      />
    </RowHoverActions>
  );
  const identity = (entry: ProgramResponsibility) => (
    <ItemLines
      lead={<WrittenText weight="semibold"><bdi>{entry.name}</bdi></WrittenText>}
      supporting={<Text type="supporting" color="secondary">{entry.description}</Text>}
    />
  );
  const since = (entry: ProgramResponsibility) => (entry.heldSince ? <DateText value={entry.heldSince} /> : <Text color="secondary">—</Text>);
  const controls = (entry: ProgramResponsibility) => (
    <Text>{entry.controls} {entry.controls === 1 ? "control" : "controls"}</Text>
  );
  const columns: TableColumn<ProgramResponsibility>[] = [
    { key: "name", header: "Responsibility", width: proportional(3, { minWidth: 0 }), renderCell: identity },
    { key: "holder", header: "Holder", width: proportional(1.5, { minWidth: 0 }), renderCell: holder },
    { key: "since", header: "Since", width: proportional(1, { minWidth: 0 }), renderCell: since },
    { key: "controls", header: "Starter controls", width: proportional(1, { minWidth: 0 }), renderCell: controls },
    { key: "actions", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<ProgramResponsibility>[] = [{
    key: "name",
    header: "Responsibility",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
        <ItemLines
          lead={<WrittenText weight="semibold"><bdi>{entry.name}</bdi></WrittenText>}
          supporting={holder(entry)}
        />
        {menu(entry)}
      </InlineRow>
    ),
  }];
  const historyColumns: TableColumn<ResponsibilityChange>[] = [
    { key: "when", header: "When", width: proportional(1, { minWidth: 0 }), renderCell: (change) => <DateText value={change.changedAt} withTime /> },
    {
      key: "responsibility",
      header: "Responsibility",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (change) => <WrittenText><bdi>{names.get(change.key) ?? change.name}</bdi></WrittenText>,
    },
    { key: "change", header: "Change", width: proportional(2.2, { minWidth: 0 }), renderCell: (change) => <WrittenText>{changeText(change)}</WrittenText> },
    { key: "by", header: "By", width: proportional(1.2, { minWidth: 0 }), renderCell: (change) => <Person person={change.changedBy} inline /> },
  ];
  const historyNarrow: TableColumn<ResponsibilityChange>[] = [{
    key: "change",
    header: "Change",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (change) => (
      <ItemLines
        lead={<WrittenText>{changeText(change)}</WrittenText>}
        supporting={(
          <Text type="supporting" color="secondary">
            <bdi>{names.get(change.key) ?? change.name}</bdi> · <DateText value={change.changedAt} withTime />
          </Text>
        )}
      />
    ),
  }];

  const editTask = task?.kind === "edit" ? task : null;
  const clearTask = task?.kind === "clear" ? task : null;
  const moveTask = task?.kind === "move" ? task : null;
  const overlays = (
    <>
      <OverlayPresence value={editTask}>
        {(active) => (
          <EditDrawer
            responsibility={active.responsibility}
            busy={busy}
            error={active.error}
            onClose={() => setTask(undefined)}
            onSubmit={(change) => void run(async () => {
              const saved = await updateResponsibility(
                access,
                active.responsibility,
                { ...change, holderMemberId: active.responsibility.holderMemberId },
                createRequestId("responsibility"),
                withRequestTimeout(),
              );
              stored(saved.responsibility);
              toast.done(`${saved.responsibility.name} saved.`);
            }, "Could not save the responsibility. It may have changed since you opened it; reload and try again.")}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={clearTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={`Remove the holder of ${active.responsibility.name}?`}
            description="Nobody will be accountable for this area until you name someone. Starter controls added meanwhile go to the owner you choose when adding them. Open items keep their owners."
            error={active.error}
            actionLabel={active.error ? "Retry" : "Remove holder"}
            actionVariant="destructive"
            isBusy={busy}
            onConfirm={() => void run(async () => {
              const saved = await updateResponsibility(
                access,
                active.responsibility,
                { name: active.responsibility.name, description: active.responsibility.description, holderMemberId: null },
                createRequestId("responsibility"),
                withRequestTimeout(),
              );
              stored(saved.responsibility);
              toast.done(`${saved.responsibility.name} has no holder.`);
            }, "Could not remove the holder. Try again.")}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={moveTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={`Move open items to ${personName(active.to)}?`}
            description={`${personName(active.from)} still owns ${itemsSentence(active.items)} in ${active.responsibility.name}. Moving them makes ${personName(active.to)} the owner, and each item records the handover.`}
            error={active.error}
            actionLabel={active.error ? "Retry" : "Move items"}
            actionVariant="primary"
            cancelLabel={`Keep with ${personName(active.from)}`}
            isBusy={busy}
            onConfirm={() => moveItems(active)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page type="settings" overlays={overlays} isBusy={query.isFetching}>
      <Region
        title="Who is accountable"
        description="App roles set what members may do. A responsibility names who answers for an area of the program, and new starter controls in that area go to its holder."
      >
        <RegisterTable
          kind="records"
          aria-label="Program responsibilities"
          data={responsibilities}
          idKey="key"
          verticalAlign="middle"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      </Region>
      <Region title="History" description="Every change of holder, name or description, newest first.">
        {history.length > 0 ? (
          <RegisterTable
            kind="log"
            aria-label="Responsibility history"
            data={history}
            idKey={(change) => `${change.key}:${change.revision}`}
            columns={historyColumns}
            narrowColumns={historyNarrow}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No changes yet"
            description="Name a holder above. Each change is kept here with its date, for your auditor."
          />
        )}
      </Region>
    </Page>
  );
}

function EditDrawer({ responsibility, busy, error, onClose, onSubmit }: {
  responsibility: ProgramResponsibility;
  busy: boolean;
  error?: string;
  onClose: () => void;
  onSubmit: (change: { name: string; description: string }) => void;
}) {
  const [name, setName] = useState(responsibility.name);
  const [description, setDescription] = useState(responsibility.description);
  const [submitted, setSubmitted] = useState(false);
  const trimmedName = trimProgramText(name);
  const trimmedDescription = trimProgramText(description);
  const nameProblem = !trimmedName || codePointLength(trimmedName) > RESPONSIBILITY_NAME_MAX
    ? `Enter a name of up to ${RESPONSIBILITY_NAME_MAX} characters.`
    : undefined;
  const descriptionProblem = !trimmedDescription || codePointLength(trimmedDescription) > TEXT_MAX
    ? "Say what this responsibility answers for."
    : undefined;
  const isDirty = name !== responsibility.name || description !== responsibility.description;

  return (
    <FormDrawer
      title={`Edit ${responsibility.name}`}
      subtitle="The holder stays the same"
      isOpen
      onClose={onClose}
      onSubmit={() => {
        setSubmitted(true);
        if (nameProblem || descriptionProblem) return;
        onSubmit({ name: trimmedName, description: trimmedDescription });
      }}
      submitLabel="Save responsibility"
      isSubmitting={busy}
      isDirty={isDirty}
      error={error}
      disabledReason={submitted ? nameProblem ?? descriptionProblem : undefined}
    >
      <TextInput
        label="Name"
        value={name}
        onChange={setName}
        isDisabled={busy}
        status={submitted && nameProblem ? { type: "error", message: nameProblem } : undefined}
      />
      <TextArea
        label="What it answers for"
        value={description}
        onChange={setDescription}
        rows={4}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={submitted && descriptionProblem ? { type: "error", message: descriptionProblem } : undefined}
      />
    </FormDrawer>
  );
}
