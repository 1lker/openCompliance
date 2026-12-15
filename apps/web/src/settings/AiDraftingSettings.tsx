import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useWorkspaceRead } from "./workspaceReads";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { InlineRow, SettingRow } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { draftingKey, readDrafting, saveDrafting, testDrafting, type DraftingSettings } from "./aiDrafting";

export default function AiDraftingSettings({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const allowed = settled && reachesSection(access, "renameWorkspace") && !isExampleWorkspace && access.workspaceId !== "demo";
  const query = useQuery({
    queryKey: draftingKey(access),
    queryFn: ({ signal }) => readDrafting(access, signal),
    enabled: allowed,
  });
  const { refetch } = query;
  const retry = useCallback(() => { void refetch(); }, [refetch]);
  useWorkspaceRead("drafting", {
    failed: allowed && query.isError, hasResult: !!query.data, isRetrying: query.isFetching, retry,
  });
  if (!allowed) return null;
  if (!query.data) return <SettingRow label="AI drafting" value={query.isPending
    ? <InlineTextSkeleton label="Loading drafting settings" /> : <Text color="secondary">Not available</Text>} />;
  return <DraftingRow key={JSON.stringify(draftingKey(access))} access={access} saved={query.data} />;
}

function DraftingRow({ access, saved }: { access: WorkspaceAccess; saved: DraftingSettings }) {
  const [editing, setEditing] = useState<DraftingSettings>();
  const toast = useActionToast();
  const test = useMutation({
    mutationFn: () => testDrafting(access),
    onSuccess: () => toast.done("Model connected"),
    onError: () => toast.failed("Connection failed. Check the saved endpoint, model and key."),
  });
  return (
    <>
      <SettingRow label="AI drafting" value={
        <InlineRow justify="end">
          <Text>{saved.enabled ? "On" : "Off"}</Text>
          {saved.enabled && <Button label="Test connection" variant="secondary" isLoading={test.isPending}
            onClick={() => test.mutate()} />}
          <Button label="Configure drafting" variant="secondary" onClick={() => setEditing(saved)} />
        </InlineRow>
      } />
      {editing && <DraftingForm access={access} saved={editing} close={() => setEditing(undefined)} />}
    </>
  );
}

function DraftingForm({ access, saved, close }: { access: WorkspaceAccess; saved: DraftingSettings; close: () => void }) {
  const [allowLocal, setAllowLocal] = useState(saved.allowLocal);
  const [enabled, setEnabled] = useState(saved.enabled);
  const [baseUrl, setBaseUrl] = useState(saved.baseUrl);
  const [model, setModel] = useState(saved.model);
  const [apiKey, setApiKey] = useState("");
  const [remove, setRemove] = useState(false);
  const cache = useQueryClient();
  const toast = useActionToast();
  const changedEndpoint = allowLocal !== saved.allowLocal || baseUrl.trim().replace(/\/+$/, "") !== saved.baseUrl;
  const dirty = enabled !== saved.enabled || changedEndpoint || model.trim() !== saved.model || !!apiKey || remove;

  // Keep the key out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveDrafting(access, {
      enabled, allowLocal, baseUrl: baseUrl.trim(), model: model.trim(), version: saved.version,
      apiKey: remove ? "" : apiKey || undefined,
    }),
    onSuccess: (result) => {
      setApiKey("");
      cache.setQueryData(draftingKey(access), result);
      close();
      toast.done("Drafting settings saved");
    },
    onError: (error) => {
      if (error instanceof ApiError && error.code === "draft_unavailable") {
        void cache.invalidateQueries({ queryKey: draftingKey(access), exact: true });
      }
    },
  });
  const busy = save.isPending;
  const error = save.error instanceof ApiError && save.error.code === "encryption_not_configured"
    ? "Configure server encryption before saving a key."
    : save.error instanceof ApiError && save.error.status === 409
      ? "Settings changed. Close and reopen to load them."
      : "Check the endpoint, network, model and key. Public endpoints require HTTPS.";
  return (
    <FormDrawer title="AI drafting" size="wide" isDirty={dirty} isSubmitting={busy} onClose={close}
      onSubmit={() => save.mutate()} submitLabel="Save changes" error={save.isError ? error : undefined}
      isSubmitDisabled={!dirty || !baseUrl.trim() || !model.trim()}>
      <CheckboxInput label="Enable AI drafting" value={enabled} onChange={setEnabled} isDisabled={busy} />
      <Text color="secondary">
        The model receives templates and workspace details, or questions with matching policies and approved answers.
      </Text>
      <CheckboxInput label="Use a local endpoint" value={allowLocal} isDisabled={busy}
        onChange={(value) => { setAllowLocal(value); setRemove(false); }} />
      {allowLocal && <Text color="secondary">Only private or loopback addresses are allowed. HTTP sends data and keys unencrypted.</Text>}
      <TextInput label="OpenAI-compatible base URL" value={baseUrl} onChange={(value) => { setBaseUrl(value); setRemove(false); }}
        placeholder={allowLocal ? "http://localhost:11434/v1" : "https://model.example/v1"} isRequired isDisabled={busy} />
      <TextInput label="Model name" value={model} onChange={setModel} isRequired isDisabled={busy} />
      <TextInput label="API key" type="password" autoComplete="new-password" value={apiKey}
        onChange={setApiKey} isDisabled={busy || remove} />
      {saved.hasKey && !apiKey && (changedEndpoint
        ? <Text>Changing the endpoint removes the saved key.</Text>
        : <CheckboxInput label="Remove saved key" value={remove} onChange={setRemove} isDisabled={busy} />)}
    </FormDrawer>
  );
}
