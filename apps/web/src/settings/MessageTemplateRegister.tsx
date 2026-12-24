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
import { ApiError } from "../shared/apiError";
import { API_LIMITS, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { PageFailure, Region, SettingRow, SettingRows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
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

function TemplateEditor({ access, action, close }: { access: WorkspaceAccess; action: Action; close: () => void }) {
  const { t } = useTranslation("workspace-admin");
  const { kind, row } = action;
  const [title, setTitle] = useState(row?.title ?? "");
  const [message, setMessage] = useState(row?.message ?? "");
  const [requestId, setRequestId] = useState(() => createRequestId());
  const client = useQueryClient();
  const toast = useActionToast();
  const refresh = () => client.invalidateQueries({ queryKey: templateKey(access), exact: true });
  const save = useMutation({
    mutationFn: () => writeTemplate(access, requestId, row, kind === "delete" ? null : { title, message }),
    onSuccess: () => {
      void refresh();
      close();
      toast.done(kind === "delete" ? t("settings.deleted") : t("settings.saved"));
    },
    onError: (error) => {
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) void refresh();
    },
  });
  const error = !save.isError ? undefined
    : save.error instanceof ApiError && [404, 409].includes(save.error.status)
      ? t("settings.templateChanged")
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
        description={t("settings.deleteNotice", { title: row.title })}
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
    if (save.isError) {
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
      <TextInput label={t("settings.templateName")} value={title} onChange={(text) => edit(setTitle, text)}
        status={missingStatus("name") ?? (nameTooLong ? { type: "error", message: t("settings.titleLimit", { limit: formatInlineCount(TITLE_MAX) }) } : undefined)}
        isDisabled={save.isPending} />
      <TextArea label={t("settings.message")} status={missingStatus("message")} description={t("settings.reminder")} value={message} onChange={(text) => edit(setMessage, text)}
        rows={5} maxLength={API_LIMITS.reviewMessageMax} isDisabled={save.isPending} />
    </FormDrawer>
  );
}
