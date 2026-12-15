import { Button } from "@astryxdesign/core/Button";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { ContentStack, InlineRow } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { draftingKey, readDrafting, saveDrafting, testDrafting, type DraftingSettings } from "./aiDrafting";

export default function AiDraftingSettings({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace } = useExampleIdentity(access);
  const allowed = reachesSection(access, "renameWorkspace") && !isExampleWorkspace && access.workspaceId !== "demo";
  const query = useQuery({
    queryKey: draftingKey(access),
    queryFn: ({ signal }) => readDrafting(access, signal),
    enabled: allowed,
  });
  if (!allowed) return null;
  if (query.isPending) return <InlineTextSkeleton label="Loading AI drafting" />;
  if (query.isError) return (
    <InlineRow>
      <Text>Could not load AI drafting settings.</Text>
      <Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />
    </InlineRow>
  );
  return <DraftingForm key={JSON.stringify([...draftingKey(access), query.data.version])} access={access} saved={query.data} />;
}

function DraftingForm({ access, saved }: { access: WorkspaceAccess; saved: DraftingSettings }) {
  const [enabled, setEnabled] = useState(saved.enabled);
  const [baseUrl, setBaseUrl] = useState(saved.baseUrl);
  const [model, setModel] = useState(saved.model);
  const [apiKey, setApiKey] = useState("");
  const [remove, setRemove] = useState(false);
  const cache = useQueryClient();
  const toast = useActionToast();
  const changedEndpoint = baseUrl.trim().replace(/\/+$/, "") !== saved.baseUrl;
  const dirty = enabled !== saved.enabled || changedEndpoint || model.trim() !== saved.model || !!apiKey || remove;

  // Keep the key out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveDrafting(access, {
      enabled, baseUrl: baseUrl.trim(), model: model.trim(), version: saved.version,
      apiKey: remove ? "" : apiKey || undefined,
    }),
    onSuccess: (result) => {
      setApiKey("");
      cache.setQueryData(draftingKey(access), result);
      toast.done("AI drafting settings saved");
    },
    onError: (error) => {
      toast.failed(error instanceof ApiError && error.status === 409
        ? "Could not save. Reload settings and check that server encryption is configured for keys."
        : "Could not save. Check the endpoint, model and key.");
    },
  });
  const test = useMutation({
    mutationFn: () => testDrafting(access),
    onSuccess: () => toast.done("Model connected"),
    onError: () => toast.failed("Connection failed. Check the saved endpoint, model and key."),
  });
  const busy = save.isPending || test.isPending;
  return (
    <ContentStack as="section" aria-label="AI drafting">
      <Switch label="Enable AI drafting" value={enabled} onChange={setEnabled} isDisabled={busy} />
      <Text color="secondary">
        Drafting sends templates and workspace details, or questions and selected published policies and approved answers,
        directly to this model. Save and enable it before testing. The test sends no workspace data.
      </Text>
      <TextInput label="OpenAI-compatible base URL" value={baseUrl} onChange={setBaseUrl}
        placeholder="http://localhost:11434/v1" isRequired isDisabled={busy} />
      <TextInput label="Model name" value={model} onChange={setModel} isRequired isDisabled={busy} />
      <TextInput label="API key" type="password" autoComplete="new-password" value={apiKey}
        onChange={setApiKey} isDisabled={busy || remove} />
      {saved.hasKey && !apiKey && (changedEndpoint
        ? <Text>Changing the endpoint removes the saved key.</Text>
        : <Switch label="Remove saved key" value={remove} onChange={setRemove} isDisabled={busy} />)}
      <InlineRow justify="end">
        <Button label="Test connection" variant="secondary" isLoading={test.isPending}
          isDisabled={busy || dirty || !saved.enabled} onClick={() => test.mutate()} />
        <Button label="Save changes" isLoading={save.isPending}
          isDisabled={busy || !dirty || !baseUrl.trim() || !model.trim()} onClick={() => save.mutate()} />
      </InlineRow>
    </ContentStack>
  );
}
