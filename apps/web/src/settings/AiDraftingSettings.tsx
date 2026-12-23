import { availabilityKey } from "../ai-drafting/transport";
import { precheckAvailabilityKey } from "../evidence-documents/prechecks";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { ToggleCard } from "../ui/layout/SettingRow";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SettingsGroup } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useWorkspaceRead } from "./workspaceReads";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { PRECHECKS_PER_DAY } from "../shared/limits";
import { reachesSection } from "../workspace-session/capabilities";
import {
  draftingKey, draftingProviderOf, draftingProviders, readDrafting, saveDrafting, testDrafting, type DraftingSettings,
} from "./aiDrafting";
import { useMissingInput } from "../ui/forms/useMissingInput";

export default function AiDraftingSettings({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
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
  if (!query.data) return <SettingsGroup title={t("settings.drafting")}>
    {query.isPending ? <RegionSkeleton label={t("settings.loadingDraft")} rows={1} />
      : <Text color="secondary">{t("settings.unavailable")}</Text>}
  </SettingsGroup>;
  return <DraftingRow key={JSON.stringify(draftingKey(access))} access={access} saved={query.data} />;
}

function DraftingRow({ access, saved }: { access: WorkspaceAccess; saved: DraftingSettings }) {
  const { t } = useTranslation("workspace-admin");
  const [editing, setEditing] = useState<DraftingSettings>();
  const [removing, setRemoving] = useState<DraftingSettings>();
  const cache = useQueryClient();
  const toast = useActionToast();
  const test = useMutation({
    mutationFn: () => testDrafting(access),
    onSuccess: () => toast.done(t("settings.connected")),
    onError: (error) => toast.failed(t(apiErrorCode(error) === "collection_paused" ? "settings.testPaused" : "settings.testFailed")),
  });
  const remove = useMutation({
    mutationFn: ({ baseUrl, enabled, model, version }: DraftingSettings) =>
      saveDrafting(access, { baseUrl, enabled, model, version, apiKey: "" }),
    onSuccess: (result) => {
      cache.setQueryData(draftingKey(access), result);
      void cache.invalidateQueries({ queryKey: availabilityKey(access), exact: true });
      void cache.invalidateQueries({ queryKey: precheckAvailabilityKey(access), exact: true });
      setRemoving(undefined);
      toast.done(t("settings.removedKey"));
    },
    onError: () => void cache.invalidateQueries({ queryKey: draftingKey(access), exact: true }),
  });
  return (
    <>
      <SettingsGroup title={t("settings.drafting")} meta={<Text color="secondary">{[saved.enabled ? t("settings.on") : t("settings.off"),
        ...(saved.evidencePrechecks ? [t("settings.readsEvidence")] : [])].join(" · ")}</Text>}
        actions={
          <>
            {(saved.enabled || saved.evidencePrechecks) && <Button label={t("settings.test")} variant="secondary" isLoading={test.isPending}
              isDisabled={!!editing || !!removing} onClick={() => test.mutate()} />}
            <Button label={t("settings.configure")} variant="secondary" onClick={() => setEditing(saved)} />
            {saved.hasKey && <MoreMenu label={t("settings.draftingActions")} alignment="end" items={[{
              label: t("settings.removeSaved"), variant: "destructive",
              onClick: () => { remove.reset(); setRemoving(saved); },
            }]} />}
          </>
        }
      />
      {removing && <ConfirmDialog
        cancelLabel={t("cancel")} title={t("settings.confirmRemove")} description={removing.evidencePrechecks ? t("settings.keyNeededEvidence") : t("settings.keyNeeded")}
        actionLabel={t("settings.removeKey")} isBusy={remove.isPending} onClose={() => setRemoving(undefined)}
        error={remove.isError ? t("settings.removeFailed") : undefined}
        onConfirm={() => remove.mutate(removing)} />}
      {editing && <DraftingForm access={access} saved={editing} close={() => setEditing(undefined)} />}
    </>
  );
}

function DraftingForm({ access, saved, close }: { access: WorkspaceAccess; saved: DraftingSettings; close: () => void }) {
  const { t } = useTranslation("workspace-admin");
  const [enabled, setEnabled] = useState(saved.enabled);
  const [evidencePrechecks, setEvidencePrechecks] = useState(saved.evidencePrechecks);
  const [baseUrl, setAddress] = useState(saved.baseUrl);
  // Evidence goes to another address only once it is turned on again for that address.
  const setBaseUrl = (address: string) => {
    setAddress(address);
    if (saved.evidencePrechecks) setEvidencePrechecks(false);
  };
  const [provider, setProvider] = useState<string | undefined>(() => draftingProviderOf(saved.baseUrl));
  const hosted = draftingProviders.find((option) => option.value === provider);
  const chooseProvider = (value: string) => {
    setProvider(value);
    // Returning to the saved provider restores its address, so the saved key is kept.
    setBaseUrl(draftingProviders.find((option) => option.value === value)?.baseUrl
      ?? (draftingProviderOf(saved.baseUrl) === "other" ? saved.baseUrl : ""));
  };
  const [model, setModel] = useState(saved.model);
  const [apiKey, setApiKey] = useState("");
  const cache = useQueryClient();
  const toast = useActionToast();
  // The server saves a pasted full address without the path it adds to each call.
  const changedEndpoint = baseUrl.trim().replace(/\/+$/, "").replace(/\/chat\/completions$/, "").replace(/\/+$/, "") !== saved.baseUrl;
  const dirty = enabled !== saved.enabled || evidencePrechecks !== saved.evidencePrechecks || changedEndpoint || model.trim() !== saved.model || !!apiKey;

  // Keep the key out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveDrafting(access, {
      enabled, evidencePrechecks, baseUrl: baseUrl.trim(), model: model.trim(), version: saved.version,
      apiKey: apiKey || undefined,
    }),
    onSuccess: (result) => {
      setApiKey("");
      cache.setQueryData(draftingKey(access), result);
      void cache.invalidateQueries({ queryKey: availabilityKey(access), exact: true });
      void cache.invalidateQueries({ queryKey: precheckAvailabilityKey(access), exact: true });
      close();
      toast.done(t("settings.draftSaved"));
    },
    onError: (error) => {
      if (error instanceof ApiError && error.code === "draft_unavailable") {
        void cache.invalidateQueries({ queryKey: draftingKey(access), exact: true });
      }
    },
  });
  const busy = save.isPending;
  const error = save.error instanceof ApiError && save.error.code === "encryption_not_configured"
    ? t("settings.encryption")
    : save.error instanceof ApiError && save.error.status === 409
      ? t("settings.stale")
      : t("settings.checkModel");
  const { showMissing, missingStatus } = useMissingInput(!baseUrl.trim() ? ["address", t("settings.addressNeeded")]
    : !model.trim() ? ["model", t("settings.modelNeeded")] : null);
  return (
    <FormDrawer
      cancelLabel={t("cancel")} title={t("settings.drafting")} size="wide" isDirty={dirty} isSubmitting={busy} onClose={close}
      onSubmit={() => save.mutate()} submitLabel={t("settings.save")} error={save.isError ? error : undefined}
      disabledReason={!dirty ? t("common:field.changeToSave") : undefined} onMissing={showMissing}>
      <ToggleCard title={t("settings.enable")} checked={enabled} onChange={setEnabled} disabled={busy}
        description={t("settings.disclosure")} />
      <ToggleCard title={t("settings.readEvidence")} checked={evidencePrechecks} onChange={setEvidencePrechecks} disabled={busy}
        isDescriptionShown description={t("settings.readEvidenceDisclosure", {
          address: baseUrl.trim() || t("settings.addressBelow"), limit: PRECHECKS_PER_DAY,
        })} />
      <Selector label={t("settings.provider")} placeholder={t("settings.chooseProvider")} value={provider}
        options={[...draftingProviders.map(({ value, label }) => ({ value, label })),
          { value: "other", label: t("settings.otherProvider") }]}
        onChange={chooseProvider} isRequired isDisabled={busy}
        labelTooltip={hosted ? t("settings.sentTo", { address: hosted.baseUrl }) : undefined} />
      {provider === "other" && <TextInput label={t("settings.baseUrl")} status={missingStatus("address")} value={baseUrl} onChange={setBaseUrl}
        placeholder={t("settings.exampleUrl")} labelTooltip={t("settings.baseUrlHelp")} isRequired isDisabled={busy} />}
      <TextInput label={t("settings.model")} status={missingStatus("model")} value={model} onChange={setModel} labelTooltip={t("settings.modelHelp")}
        isRequired isDisabled={busy} />
      <TextInput label={t("settings.key")} type="password" autoComplete="new-password" value={apiKey}
        onChange={setApiKey} isDisabled={busy}
        description={saved.hasKey && !changedEndpoint ? t("settings.keyKept") : undefined} />
      {saved.hasKey && !apiKey && changedEndpoint && <Text>{t("settings.changeEndpoint")}</Text>}
    </FormDrawer>
  );
}
