import { formatInlineCount } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listTemplates, templateKey, writeTemplate, type MessageTemplate } from "../auditor-review/templateTransport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { API_LIMITS, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange } from "../shared/savedChanges";
import { useActionToast } from "../ui/feedback";
import { PageFailure, Region, SettingRow, SettingRows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useMissingInput } from "../ui/forms/useMissingInput";

type Action = { kind: "add"; row: null } | { kind: "edit" | "delete"; row: MessageTemplate };

export function MessageTemplateRegister({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const [action, setAction] = useState<Action | null>(null);
  const templates = useQuery({
    queryKey: templateKey(access),
    queryFn: ({ signal }) => listTemplates(signal),
  });

  return (
    <Region
      title={t("settings.templates")}
      headingId="message-templates-heading"
      level={2}
      actions={<Button label={t("settings.addTemplate")} variant="secondary" onClick={() => setAction({ kind: "add", row: null })} />}
    >
      {templates.isPending && <RegionSkeleton label={t("settings.loadingTemplates")} rows={2} />}
      {templates.isError && (
        <PageFailure
          kind={templates.data ? "refresh" : "load"}
          loadedAt={templates.data ? new Date(templates.dataUpdatedAt).toISOString() : undefined}
          title={t("settings.templatesFailed")}
          isRetrying={templates.isFetching}
          onRetry={() => void templates.refetch()}
        />
      )}
      {templates.data?.length === 0 && (
        <EmptyState isCompact headingLevel={3} title={t("settings.noTemplates")} description={t("settings.templatesHint")} />
      )}
      {templates.data && templates.data.length > 0 && (
        // One bordered group of rows, as the workspace's identity and roles beside it are drawn.
        <SettingRows aria-label={t("settings.templates")}>
          {templates.data.map((row) => (
            <SettingRow
              key={row.id}
              label={<bdi>{row.title}</bdi>}
              description={<WrittenText type="supporting" color="secondary">{row.message}</WrittenText>}
              value={(
                <MoreMenu
                  label={t("settings.templateActions", { title: row.title })}
                  alignment="end"
                  items={[
                    { id: "edit", label: t("settings.editTemplate"), onClick: () => setAction({ kind: "edit", row }) },
                    { id: "delete", label: t("settings.deleteTemplate"), onClick: () => setAction({ kind: "delete", row }) },
                  ]}
                />
              )}
            />
          ))}
        </SettingRows>
      )}
      <OverlayPresence value={action}>
        {(active) => <TemplateEditor access={access} action={active} close={() => setAction(null)} />}
      </OverlayPresence>
    </Region>
  );
}

/** A colleague deleted the template that the form was opened on. */
class TemplateDeletedError extends Error {
  constructor() {
    super("The template was deleted since the form opened");
    this.name = "TemplateDeletedError";
  }
}

const isNotFound = (error: unknown) => error instanceof ApiError && error.status === 404;
const isStale = (error: unknown) => apiErrorCode(error) === "stale_revision";

function TemplateEditor({ access, action, close }: { access: WorkspaceAccess; action: Action; close: () => void }) {
  const { t } = useTranslation("workspace-admin");
  const { kind } = action;
  // The template as this form last read it; a refused save replaces it with the newer one.
  const [row, setRow] = useState(action.row);
  const [changes, setChanges] = useState<readonly SavedChange[]>([]);
  const [title, setTitle] = useState(row?.title ?? "");
  const [message, setMessage] = useState(row?.message ?? "");
  const [requestId, setRequestId] = useState(() => createRequestId());
  const client = useQueryClient();
  const toast = useActionToast();
  const refresh = () => client.invalidateQueries({ queryKey: templateKey(access), exact: true });
  const save = useMutation({
    mutationFn: async () => {
      setChanges([]);
      if (kind === "delete") {
        // One that a colleague deleted first is gone, as asked.
        await writeTemplate(access, requestId, row, null).catch((error: unknown) => { if (!isNotFound(error)) throw error; });
        return;
      }
      const draft = { title, message };
      if (!row) {
        await writeTemplate(access, requestId, null, draft);
        return;
      }
      await saveOverRead({
        opened: row,
        save: (read) => writeTemplate(access, read === row ? requestId : createRequestId(), read, draft),
        reload: async () => {
          const saved = (await listTemplates(withRequestTimeout())).find(({ id }) => id === row.id);
          if (!saved) throw new TemplateDeletedError();
          return saved;
        },
        changesForm: (saved) => hasSavedChanges(row, saved, ["title", "message"]),
        isRefused: isStale,
      }).catch((error: unknown) => { throw isNotFound(error) ? new TemplateDeletedError() : error; });
    },
    onSuccess: () => {
      void refresh();
      close();
      toast.done(kind === "delete" ? t("settings.deleted") : t("settings.saved"));
    },
    onError: (error) => {
      if (error instanceof RecordChangedError) {
        showNewer(error.saved as MessageTemplate);
        void refresh();
      } else if (error instanceof TemplateDeletedError) {
        setRow(null);
        setRequestId(createRequestId());
        void refresh();
      } else if (isStale(error)) void refresh();
    },
  });

  /** Brings the form up to date after a refused save: what was typed stays, and the changes are named. */
  function showNewer(saved: MessageTemplate) {
    if (!row) return;
    const merged = mergeSavedChanges({ title: row.title, message: row.message }, { title: saved.title, message: saved.message }, { title, message }, [
      { key: "title", label: t("settings.templateName"), show: (values) => <bdi>{values.title}</bdi> },
      { key: "message", label: t("settings.message"), isWhole: true, show: (values) => <WrittenText>{values.message}</WrittenText> },
    ]);
    setChanges(merged.changes);
    setTitle(merged.draft.title);
    setMessage(merged.draft.message);
    setRow(saved);
    setRequestId(createRequestId());
  }

  const error = !save.isError || save.error instanceof RecordChangedError ? undefined
    : save.error instanceof TemplateDeletedError ? t("settings.templateDeleted")
      : kind === "delete" && isStale(save.error) ? t("shell-home:savedChanges.decideAgain")
        : save.error instanceof ApiError && save.error.status === 400
          ? t("settings.unique")
          : t("settings.updateFailed");
  const nameTooLong = [...title.trim()].length > TITLE_MAX;
  const dirty = title !== (row?.title ?? "") || message !== (row?.message ?? "");
  const { showMissing, missingStatus } = useMissingInput(!title.trim() ? ["name", t("settings.nameRequired")]
    : nameTooLong ? ["name", t("settings.titleLimit", { limit: formatInlineCount(TITLE_MAX) })]
      : !message.trim() ? ["message", t("settings.messageRequired")] : null);
  if (kind === "delete") {
    return (
      <ConfirmDialog
        cancelLabel={t("cancel")}
        title={t("settings.confirmTemplate")}
        description={t("settings.deleteNotice", { title })}
        actionLabel={t("settings.deleteTemplate")}
        actionVariant="destructive"
        onClose={close}
        onConfirm={() => save.mutate()}
        isBusy={save.isPending}
        error={error}
      />
    );
  }
  function edit(set: (text: string) => void, text: string) {
    if (save.isError && !(save.error instanceof RecordChangedError || save.error instanceof TemplateDeletedError)) {
      save.reset();
      setRequestId(createRequestId());
    }
    set(text);
  }
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen
      size="wide"
      title={row ? t("settings.editTemplate") : t("settings.addTemplate")}
      onClose={close}
      onSubmit={() => { if (dirty && !save.isPending) save.mutate(); }}
      submitLabel={t("settings.saveTemplate")}
      isSubmitting={save.isPending}
      isDirty={dirty}
      onMissing={showMissing} disabledReason={row && !dirty ? t("settings.change") : undefined}
      error={error}
    >
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <TextInput label={t("settings.templateName")} value={title} onChange={(text) => edit(setTitle, text)}
        status={missingStatus("name") ?? (nameTooLong ? { type: "error", message: t("settings.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) } : undefined)}
        isDisabled={save.isPending} />
      <TextArea label={t("settings.message")} status={missingStatus("message")} description={t("settings.reminder")} value={message} onChange={(text) => edit(setMessage, text)}
        rows={5} maxLength={API_LIMITS.reviewMessageMax} isDisabled={save.isPending} />
    </FormDrawer>
  );
}
