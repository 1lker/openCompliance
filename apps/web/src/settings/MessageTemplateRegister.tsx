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

type Action = { kind: "add"; row: null } | { kind: "edit" | "delete"; row: MessageTemplate };

export function MessageTemplateRegister({ access }: { access: WorkspaceAccess }) {
  const [action, setAction] = useState<Action | null>(null);
  const templates = useQuery({
    queryKey: templateKey(access),
    queryFn: ({ signal }) => listTemplates(signal),
  });

  return (
    <Region
      title="Message templates"
      headingId="message-templates-heading"
      level={2}
      actions={<Button label="Add template" variant="secondary" onClick={() => setAction({ kind: "add", row: null })} />}
    >
      {templates.isPending && <RegionSkeleton label="Loading message templates" rows={2} />}
      {templates.isError && (
        <PageFailure
          kind={templates.data ? "refresh" : "load"}
          loadedAt={templates.data ? new Date(templates.dataUpdatedAt).toISOString() : undefined}
          title="Could not load message templates"
          isRetrying={templates.isFetching}
          onRetry={() => void templates.refetch()}
        />
      )}
      {templates.data?.length === 0 && (
        <EmptyState isCompact headingLevel={3} title="No workspace templates" description="Add a reply for reviewers to use alongside the standard templates." />
      )}
      {templates.data && templates.data.length > 0 && (
        // One bordered group of rows, as the workspace's identity and roles beside it are drawn.
        <SettingRows aria-label="Message templates">
          {templates.data.map((row) => (
            <SettingRow
              key={row.id}
              label={<bdi>{row.title}</bdi>}
              description={<WrittenText type="supporting" color="secondary">{row.message}</WrittenText>}
              value={(
                <MoreMenu
                  label={`Actions for ${row.title}`}
                  alignment="end"
                  items={[
                    { id: "edit", label: "Edit template", onClick: () => setAction({ kind: "edit", row }) },
                    { id: "delete", label: "Delete template", onClick: () => setAction({ kind: "delete", row }) },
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
      toast.done(kind === "delete" ? "Template deleted." : "Template saved.");
    },
    onError: (error) => {
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) void refresh();
    },
  });
  const error = !save.isError ? undefined
    : save.error instanceof ApiError && [404, 409].includes(save.error.status)
      ? "This template changed. Close and reopen it to see the latest version."
      : save.error instanceof ApiError && save.error.status === 400
        ? "Use a unique name and check the message."
        : "Could not update message templates. Try again.";
  if (kind === "delete") {
    return (
      <ConfirmDialog
        title="Delete template?"
        description={`Reviewers will lose access to “${row.title}”. Existing replies stay unchanged.`}
        actionLabel="Delete template"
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
  const nameTooLong = [...title.trim()].length > TITLE_MAX;
  const dirty = title !== (row?.title ?? "") || message !== (row?.message ?? "");
  const disabledReason = !title.trim() ? "Enter a name."
    : nameTooLong ? "Shorten the template name."
    : !message.trim() ? "Enter a message."
    : !dirty ? "Change the name or message." : undefined;
  return (
    <FormDrawer
      isOpen
      size="wide"
      title={row ? "Edit template" : "Add template"}
      subtitle="All workspace reviewers can see this text. Leave out private evidence."
      onClose={close}
      onSubmit={() => { if (!disabledReason && !save.isPending) save.mutate(); }}
      submitLabel="Save template"
      isSubmitting={save.isPending}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error}
    >
      <TextInput label="Template name" value={title} onChange={(text) => edit(setTitle, text)}
        status={nameTooLong ? { type: "error", message: `Use ${TITLE_MAX} characters or fewer.` } : undefined}
        isDisabled={save.isPending} />
      <TextArea label="Message" value={message} onChange={(text) => edit(setMessage, text)}
        rows={5} maxLength={API_LIMITS.reviewMessageMax} isDisabled={save.isPending} />
    </FormDrawer>
  );
}
