import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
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
import { handOverWork, listMembers, memberRoleLabel } from "../members/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, RESPONSIBILITY_NAME_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DescriptionTip, usePageHelp } from "../ui/DescriptionTip";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, InlineFacts, InlineRow, ItemLines, Page, PageFailure, Region, RegisterTable, RowHoverActions, Rows, ListRow, TableRowButton } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBand, PeekProperties } from "../ui/overlay/ResultCard";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { HolderRow } from "../ui/people/HolderRow";
import { OwnerField } from "../ui/people/OwnerField";
import { memberLabel } from "../members/memberText";
import { Person, type PersonRecord } from "../ui/Person";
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

/** Members who may hold a responsibility: the team's own people, not outside auditors or testers. */
const HOLDER_ROLES: readonly AssignmentRole[] = ["operator", "participant"];

type Task =
  | { kind: "edit"; responsibility: ProgramResponsibility; errorKey?: string }
  | { kind: "clear"; responsibility: ProgramResponsibility; errorKey?: string }
  | {
    kind: "move";
    responsibility: ProgramResponsibility;
    from: PersonRecord;
    to: PersonRecord;
    items: ResponsibilityOpenItem[];
    errorKey?: string;
  };

function itemsSentence(items: readonly ResponsibilityOpenItem[]) {
  const controls = items.filter((item) => item.kind === "control").length;
  const requests = items.length - controls;
  const controlText = translate("responsibilities.controls", { count: controls, value: formatInlineCount(controls) });
  const requestText = translate("responsibilities.requests", { count: requests, value: formatInlineCount(requests) });
  if (!controls) return requestText;
  if (!requests) return controlText;
  return translate("responsibilities.items", { controls: controlText, requests: requestText });
}

/** What one change did, in words. */
function changeText(change: ResponsibilityChange) {
  if (!change.holderChanged) return translate("responsibilities.edited");
  if (change.holder && change.previousHolder) {
    return translate("responsibilities.tookOver", {
      name: memberLabel(change.holder), previous: memberLabel(change.previousHolder),
    });
  }
  if (change.holder) return translate("responsibilities.named", { name: memberLabel(change.holder) });
  return change.previousHolder
    ? translate("responsibilities.removedPrevious", { name: memberLabel(change.previousHolder) })
    : translate("responsibilities.removed");
}

export default function ResponsibilitiesView({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const help = usePageHelp(t("responsibilities.title"), t("responsibilities.accountableHint"));
  const [peekKey, setPeekKey] = useState<ProgramResponsibility["key"]>();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = responsibilityKeys.list(access);
  const query = useQuery({ queryKey: key, queryFn: ({ signal }) => readResponsibilities(access, signal) });
  const [task, setTask] = useState<Task>();
  const [busy, setBusy] = useState(false);
  // The directory and the member handover require the same permission.
  const canReadMembers = !lacksViewCapability(access, "members");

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
    if (!previous || !next || !canReadMembers) return;
    try {
      const items = await readOpenItems(access, responsibility.key, previous.id, withRequestTimeout());
      if (items.length > 0) setTask({ kind: "move", responsibility: saved.responsibility, from: previous, to: next, items });
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAccessChange(failure);
    }
  }

  async function run(work: () => Promise<void>, errorKey: string) {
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
      setTask((current) => current && { ...current, errorKey });
    } finally {
      setBusy(false);
    }
  }

  function moveItems(active: Extract<Task, { kind: "move" }>) {
    void run(async () => {
      const outcome = await handOverWork(
        access,
        active.from.id,
        t("responsibilities.handedOver", { name: active.responsibility.name, person: memberLabel(active.to) }),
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
      const to = memberLabel(active.to);
      const value = formatInlineCount(moved);
      toast.done(outcome.skipped.length > 0
        ? t("responsibilities.partial", { value, total: formatInlineCount(active.items.length), to, from: memberLabel(active.from) })
        : t("responsibilities.moved", { count: moved, value, to }));
    }, "responsibilities.moveFailed");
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
          title={t("responsibilities.loadFailed")}
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }
  const { responsibilities, history } = query.data;
  const names = new Map(responsibilities.map((entry) => [entry.key, entry.name]));

  // Assignment eligibility stays with the picker. Only administrators can read other members’ presets.
  async function holderLabels(ids: readonly string[], signal: AbortSignal) {
    const labels = new Map([[access.memberId, memberRoleLabel(access)]]);
    if (!canReadMembers) return labels;
    try {
      // Each eligible role can contribute a full page. Resolve the union in bounded directory reads.
      for (let start = 0; start < ids.length; start += REGISTER_PAGE_SIZE) {
        const batch = ids.slice(start, start + REGISTER_PAGE_SIZE);
        const { members } = await listMembers(access, null, signal, undefined, batch);
        for (const member of members) labels.set(member.memberId, memberRoleLabel(member));
      }
    } catch (failure) {
      // A directory outage must not block assignment. Access failures still close the picker.
      if (signal.aborted || isScopeFailure(failure)) throw failure;
    }
    for (const id of ids) {
      if (!labels.has(id)) labels.set(id, t("responsibilities.unknownRole"));
    }
    return labels;
  }

  const holder = (entry: ProgramResponsibility) => (
    <OwnerField
      access={access}
      owner={entry.holder ?? null}
      canChange
      label={t("responsibilities.holder")}
      emptyLabel={t("responsibilities.noHolder")}
      messages={{
        updated: t("responsibilities.holderMessages.updated"),
        stale: t("responsibilities.holderMessages.stale"),
        failed: t("responsibilities.holderMessages.failed"),
        current: t("responsibilities.holderMessages.current"),
      }}
      roles={HOLDER_ROLES}
      isBoundedToCell
      readRoleLabels={holderLabels}
      onSave={(memberId, requestId) => saveHolder(entry, memberId, requestId)}
      onReload={() => void query.refetch()}
      onAuthFailure={onAccessChange}
    />
  );
  const menu = (entry: ProgramResponsibility) => (
    <RowHoverActions>
      <MoreMenu
        alignment="end"
        label={t("responsibilities.actionsFor", { name: entry.name })}
        items={[
          { label: t("responsibilities.editDetails"), onClick: () => setTask({ kind: "edit", responsibility: entry }) },
          ...(entry.holder
            ? [{ label: t("responsibilities.removeHolder"), variant: "destructive" as const, onClick: () => setTask({ kind: "clear", responsibility: entry }) }]
            : []),
        ]}
      />
    </RowHoverActions>
  );
  const identity = (entry: ProgramResponsibility) => (
    <InlineRow wrap="nowrap">
      <TableRowButton label={entry.name} selected={entry.key === peekKey} onClick={() => setPeekKey(entry.key)}>
        <InlineRow as="span" wrap="nowrap">
          <WrittenText weight="semibold"><bdi>{entry.name}</bdi></WrittenText>
          <Icon icon="chevronRight" size="sm" color="secondary" />
        </InlineRow>
      </TableRowButton>
      <DescriptionTip opensBelow title={entry.name} description={entry.description} />
    </InlineRow>
  );
  const since = (entry: ProgramResponsibility) => entry.heldSince ? <DateText value={entry.heldSince} /> : null;
  const controls = (entry: ProgramResponsibility) =>
    t("responsibilities.controls", { count: entry.controls, value: formatInlineCount(entry.controls) });
  const columns: TableColumn<ProgramResponsibility>[] = [
    { key: "name", header: t("responsibilities.responsibility"), width: proportional(2.2, { minWidth: 0 }), renderCell: identity },
    { key: "holder", header: t("responsibilities.holder"), width: proportional(1.9, { minWidth: 0 }), renderCell: holder },
    { key: "since", header: t("responsibilities.since"), width: proportional(1, { minWidth: 0 }), renderCell: (entry) => <Text color="secondary">{since(entry) ?? "—"}</Text> },
    { key: "controls", header: t("responsibilities.starterControls"), align: "end", width: proportional(1.2, { minWidth: 0 }), renderCell: (entry) => <Text color="secondary" hasTabularNumbers>{controls(entry)}</Text> },
    { key: "actions", header: <VisuallyHidden>{t("responsibilities.actions")}</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<ProgramResponsibility>[] = [{
    key: "name",
    header: t("responsibilities.responsibility"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <HolderRow
        name={identity(entry)}
        holder={holder(entry)}
        menu={menu(entry)}
        facts={<InlineFacts items={[since(entry), controls(entry)]} />}
      />
    ),
  }];
  const historyColumns: TableColumn<ResponsibilityChange>[] = [
    { key: "when", header: t("responsibilities.when"), width: proportional(2.6, { minWidth: 0 }), renderCell: (change) => <DateText value={change.changedAt} withTime hasRelativeHint /> },
    {
      key: "responsibility",
      header: t("responsibilities.responsibility"),
      width: proportional(1.9, { minWidth: 0 }),
      renderCell: (change) => <WrittenText><bdi>{names.get(change.key) ?? change.name}</bdi></WrittenText>,
    },
    { key: "change", header: t("responsibilities.change"), width: proportional(2.2, { minWidth: 0 }), renderCell: (change) => <WrittenText>{changeText(change)}</WrittenText> },
    { key: "by", header: t("responsibilities.by"), width: proportional(1.9, { minWidth: 0 }), renderCell: (change) => <Person person={change.changedBy} inline /> },
  ];
  const historyNarrow: TableColumn<ResponsibilityChange>[] = [{
    key: "change",
    header: t("responsibilities.change"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (change) => (
      <ItemLines
        lead={<WrittenText>{changeText(change)}</WrittenText>}
        supporting={(
          <Text type="supporting" color="secondary">
            <bdi>{names.get(change.key) ?? change.name}</bdi> · <DateText value={change.changedAt} withTime hasRelativeHint />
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
      <OverlayPresence value={responsibilities.find((entry) => entry.key === peekKey) ?? null}>
        {(entry) => {
          const changes = history.filter((change) => change.key === entry.key);
          return (
            <PeekPanel
              title={entry.name}
              isOpen
              onClose={() => setPeekKey(undefined)}
              footer={(
                <Button
                  variant="primary"
                  label={t("responsibilities.editDetails")}
                  onClick={() => {
                    setPeekKey(undefined);
                    setTask({ kind: "edit", responsibility: entry });
                  }}
                />
              )}
            >
              <PeekBand title={t("responsibilities.description")}>
                <WrittenText>{entry.description}</WrittenText>
              </PeekBand>
              <PeekProperties rows={[
                { label: t("responsibilities.holder"), value: <Person person={entry.holder} emptyLabel={t("responsibilities.noHolder")} /> },
                { label: t("responsibilities.since"), value: since(entry) ?? "—" },
                { label: t("responsibilities.starterControls"), value: controls(entry) },
              ]} />
              <PeekBand title={t("responsibilities.history")}>
                {changes.length ? (
                  <Rows aria-label={t("responsibilities.historyTable")}>
                    {changes.map((change) => (
                      <ListRow
                        key={change.revision}
                        title={changeText(change)}
                        body={(
                          <InlineRow>
                            <Person person={change.changedBy} size="supporting" inline />
                            <Text type="supporting" color="secondary">
                              <DateText value={change.changedAt} withTime hasRelativeHint />
                            </Text>
                          </InlineRow>
                        )}
                      />
                    ))}
                  </Rows>
                ) : (
                  <EmptyState placement="region" variant="first-use">{t("responsibilities.historyEmpty")}</EmptyState>
                )}
              </PeekBand>
            </PeekPanel>
          );
        }}
      </OverlayPresence>
      <OverlayPresence value={editTask}>
        {(active) => (
          <EditDrawer
            responsibility={active.responsibility}
            busy={busy}
            error={active.errorKey ? t(active.errorKey) : undefined}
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
              toast.done(t("responsibilities.saved", { name: saved.responsibility.name }));
            }, "responsibilities.saveFailed")}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={clearTask}>
        {(active) => (
          <ConfirmDialog
            cancelLabel={t("cancel")}
            onClose={() => setTask(undefined)}
            title={t("responsibilities.removeTitle", { name: active.responsibility.name })}
            description={(
              <>
                {t("responsibilities.removeHint")}
                <DescriptionTip inline title={t("responsibilities.removeHolder")} description={t("responsibilities.removeHelp")} />
              </>
            )}
            error={active.errorKey ? t(active.errorKey) : undefined}
            actionLabel={active.errorKey ? t("responsibilities.retry") : t("responsibilities.removeHolder")}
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
              toast.done(t("responsibilities.cleared", { name: saved.responsibility.name }));
            }, "responsibilities.removeFailed")}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={moveTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={t("responsibilities.moveTitle", { name: memberLabel(active.to) })}
            description={(
              <>
                {t("responsibilities.moveHint", {
                  from: memberLabel(active.from), items: itemsSentence(active.items), name: active.responsibility.name,
                })}
                <DescriptionTip
                  inline
                  title={t("responsibilities.move")}
                  description={t("responsibilities.moveHelp", { to: memberLabel(active.to) })}
                />
              </>
            )}
            error={active.errorKey ? t(active.errorKey) : undefined}
            actionLabel={active.errorKey ? t("responsibilities.retry") : t("responsibilities.move")}
            actionVariant="primary"
            cancelLabel={t("responsibilities.keep", { name: memberLabel(active.from) })}
            isBusy={busy}
            onConfirm={() => moveItems(active)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="settings"
      overlays={overlays}
      isBusy={query.isFetching}
      status={help.trigger}
      notice={help.notice}
    >
      <Region title={t("responsibilities.accountable")} isTitleHidden>
        <RegisterTable
          kind="records"
          aria-label={t("responsibilities.title")}
          data={responsibilities}
          idKey="key"
          verticalAlign="middle"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      </Region>
      <Region
        title={t("responsibilities.history")}
        description={history.length === 0 ? t("responsibilities.historyEmptyHint") : undefined}
      >
        {history.length > 0 ? (
          <RegisterTable
            kind="log"
            aria-label={t("responsibilities.historyTable")}
            data={history}
            idKey={(change) => `${change.key}:${change.revision}`}
            columns={historyColumns}
            narrowColumns={historyNarrow}
          />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
          >
            {t("responsibilities.historyEmpty")}
          </EmptyState>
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
  const { t } = useTranslation("workspace-admin");
  const [name, setName] = useState(responsibility.name);
  const [description, setDescription] = useState(responsibility.description);
  const [submitted, setSubmitted] = useState(false);
  const trimmedName = trimProgramText(name);
  const trimmedDescription = trimProgramText(description);
  const nameProblem = !trimmedName || codePointLength(trimmedName) > RESPONSIBILITY_NAME_MAX
    ? t("responsibilities.nameLimit", { limit: formatInlineCount(RESPONSIBILITY_NAME_MAX) })
    : undefined;
  const descriptionProblem = !trimmedDescription || codePointLength(trimmedDescription) > TEXT_MAX
    ? t("responsibilities.descriptionRequired")
    : undefined;
  const isDirty = name !== responsibility.name || description !== responsibility.description;

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("responsibilities.edit", { name: responsibility.name })}
      isOpen
      onClose={onClose}
      onSubmit={() => {
        setSubmitted(true);
        if (nameProblem || descriptionProblem) return;
        onSubmit({ name: trimmedName, description: trimmedDescription });
      }}
      submitLabel={t("responsibilities.save")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error}
      disabledReason={submitted ? nameProblem ?? descriptionProblem : undefined}
    >
      <TextInput
        label={t("responsibilities.name")}
        labelTooltip={t("responsibilities.holderUnchanged")}
        value={name}
        onChange={setName}
        isDisabled={busy}
        status={submitted && nameProblem ? { type: "error", message: nameProblem } : undefined}
      />
      <TextArea
        label={t("responsibilities.description")}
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
