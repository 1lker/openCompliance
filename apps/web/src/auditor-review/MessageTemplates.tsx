import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { meets } from "../workspace-session/capabilities";
import { addTemplate, listTemplates, standardTemplates, templateKey } from "./templateTransport";

const messageLimit = 1000;

export function MessagePicker({ value, onChange, busy, limit }: {
  value: string;
  onChange: (draft: string) => void;
  busy: boolean;
  limit: number;
}) {
  const { access } = useWorkspaceRoute();
  const custom = useQuery({
    queryKey: access ? templateKey(access) : ["finding-message-templates", "signed-out"],
    queryFn: ({ signal }) => listTemplates(signal),
    enabled: Boolean(access && access.workspaceId !== "demo"),
  });
  const choices = [...standardTemplates, ...(custom.data ?? [])];
  const prefix = value.trim() ? value.trimEnd() + "\n\n" : "";
  return (
    <>
      <Selector
        label="Message template"
        isOptional
        description="Insert text into your draft, then edit it before submitting."
        value=""
        options={choices.map(({ title, message }, index) => ({
          value: String(index),
          label: index < standardTemplates.length ? title : `Workspace · ${title}`,
          disabled: (prefix + message).length > limit,
        }))}
        onChange={(key) => {
          const choice = choices[Number(key)];
          if (key && choice && (prefix + choice.message).length <= limit) onChange(prefix + choice.message);
        }}
        isDisabled={busy}
      />
      {custom.isError && (
        <PageFailure kind="load" title="Could not load workspace templates" onRetry={() => void custom.refetch()} />
      )}
    </>
  );
}

export function AddTemplate({ access }: { access: WorkspaceAccess }) {
  const [open, setOpen] = useState(false);
  if (access.workspaceId === "demo" || !meets(access, "workspace_administration:workspace")) return null;
  return (
    <>
      <Button label="Add message template" variant="secondary" onClick={() => setOpen(true)} />
      <OverlayPresence value={open}>
        <TemplateDrawer access={access} close={() => setOpen(false)} />
      </OverlayPresence>
    </>
  );
}

function TemplateDrawer({ access, close }: { access: WorkspaceAccess; close: () => void }) {
  const [title, setTitle] = useState("");
  const [message, setMessage] = useState("");
  const [requestId, setRequestId] = useState(() => createRequestId());
  const tooLong = [...title.trim()].length > TITLE_MAX;
  const client = useQueryClient();
  const toast = useActionToast();
  const save = useMutation({
    mutationFn: () => addTemplate(access, { title, message }, requestId),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: templateKey(access), exact: true });
      close();
      toast.done("Message template added.");
    },
  });
  function edit(set: (text: string) => void, text: string) {
    if (save.isError) {
      save.reset();
      setRequestId(createRequestId());
    }
    set(text);
  }
  return (
    <FormDrawer
      isOpen
      title="Add message template"
      subtitle="All reviewers in this workspace can use this text. Leave out private evidence."
      onClose={close}
      onSubmit={() => { if (!tooLong && title.trim() && message.trim() && !save.isPending) save.mutate(); }}
      submitLabel="Save template"
      isSubmitting={save.isPending}
      isDirty={Boolean(title || message)}
      disabledReason={!title.trim() ? "Enter a name." : !message.trim() ? "Enter a message." : undefined}
      error={save.isError ? "Could not save the template. Check that the name is unique and try again." : undefined}
    >
      <TextInput label="Template name" value={title} onChange={(text) => edit(setTitle, text)}
        status={tooLong ? { type: "error", message: "Use 160 characters or fewer." } : undefined}
        isDisabled={save.isPending} />
      <TextArea label="Message" value={message} onChange={(text) => edit(setMessage, text)}
        rows={5} maxLength={messageLimit} isDisabled={save.isPending} />
    </FormDrawer>
  );
}
