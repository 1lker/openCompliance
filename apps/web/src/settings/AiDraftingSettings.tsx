import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SettingsGroup } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useWorkspaceRead } from "./workspaceReads";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { draftingKey, readDrafting, saveDrafting, testDrafting, type DraftingSettings } from "./aiDrafting";

export default function AiDraftingSettings({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const allowed = settled && reachesSection(access, "aiDrafting") && !isExampleWorkspace && access.workspaceId !== "demo";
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
  if (!query.data) return <SettingsGroup title="AI drafting">
    {query.isPending ? <RegionSkeleton label="Loading drafting settings" rows={1} />
      : <Text color="secondary">Not available</Text>}
  </SettingsGroup>;
  return <DraftingRow key={JSON.stringify(draftingKey(access))} access={access} saved={query.data} />;
}

function DraftingRow({ access, saved }: { access: WorkspaceAccess; saved: DraftingSettings }) {
  const [editing, setEditing] = useState<DraftingSettings>();
  const [removing, setRemoving] = useState<DraftingSettings>();
  const cache = useQueryClient();
  const toast = useActionToast();
  const test = useMutation({
    mutationFn: () => testDrafting(access),
    onSuccess: () => toast.done("Model connected"),
    onError: () => toast.failed("Connection failed. Check the saved endpoint, model and key."),
  });
  const remove = useMutation({
    mutationFn: ({ baseUrl, enabled, model, version }: DraftingSettings) =>
      saveDrafting(access, { baseUrl, enabled, model, version, apiKey: "" }),
    onSuccess: (result) => {
      cache.setQueryData(draftingKey(access), result);
      setRemoving(undefined);
      toast.done("Key removed");
    },
    onError: () => void cache.invalidateQueries({ queryKey: draftingKey(access), exact: true }),
  });
  return (
    <>
      <SettingsGroup title="AI drafting" meta={<Text color="secondary">{saved.enabled ? "On" : "Off"}</Text>}
        actions={
          <>
            {saved.enabled && <Button label="Test connection" variant="secondary" isLoading={test.isPending}
              isDisabled={!!editing || !!removing} onClick={() => test.mutate()} />}
            <Button label="Configure drafting" variant="secondary" onClick={() => setEditing(saved)} />
            {saved.hasKey && <MoreMenu label="Drafting actions" alignment="end" items={[{
              label: "Remove saved key", variant: "destructive",
              onClick: () => { remove.reset(); setRemoving(saved); },
            }]} />}
          </>
        }
      />
      {removing && <ConfirmDialog title="Remove saved key?" description="Drafting will stop working if the model requires a key."
        actionLabel="Remove key" isBusy={remove.isPending} onClose={() => setRemoving(undefined)}
        error={remove.isError ? "Could not remove the key. Close and check the latest settings." : undefined}
        onConfirm={() => remove.mutate(removing)} />}
      {editing && <DraftingForm access={access} saved={editing} close={() => setEditing(undefined)} />}
    </>
  );
}

function DraftingForm({ access, saved, close }: { access: WorkspaceAccess; saved: DraftingSettings; close: () => void }) {
  const [enabled, setEnabled] = useState(saved.enabled);
  const [baseUrl, setBaseUrl] = useState(saved.baseUrl);
  const [model, setModel] = useState(saved.model);
  const [apiKey, setApiKey] = useState("");
  const cache = useQueryClient();
  const toast = useActionToast();
  const changedEndpoint = baseUrl.trim().replace(/\/+$/, "") !== saved.baseUrl;
  const dirty = enabled !== saved.enabled || changedEndpoint || model.trim() !== saved.model || !!apiKey;

  // Keep the key out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveDrafting(access, {
      enabled, baseUrl: baseUrl.trim(), model: model.trim(), version: saved.version,
      apiKey: apiKey || undefined,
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
      <Text color="secondary">The model receives workspace details, templates, questions and matching records.</Text>
      <TextInput label="OpenAI-compatible base URL" value={baseUrl} onChange={setBaseUrl}
        placeholder="https://model.example/v1" isRequired isDisabled={busy} />
      <TextInput label="Model name" value={model} onChange={setModel} isRequired isDisabled={busy} />
      <TextInput label="API key" type="password" autoComplete="new-password" value={apiKey}
        onChange={setApiKey} isDisabled={busy} />
      {saved.hasKey && !apiKey && changedEndpoint && <Text>Changing the endpoint removes the saved key.</Text>}
    </FormDrawer>
  );
}
