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
import { withRequestTimeout } from "../shared/timeouts";
import { reachesSection } from "../workspace-session/capabilities";
import {
  draftingKey, draftingProviderOf, draftingProviders, readDrafting, saveDrafting, testDrafting, type DraftingSettings,
} from "./aiDrafting";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange } from "../shared/savedChanges";

/** The fields a colleague may have changed under an open form. */
type DraftingValues = Omit<DraftingSettings, "version">;
const valuesOf = ({ enabled, evidencePrechecks, baseUrl, model, hasKey }: DraftingSettings): DraftingValues =>
  ({ enabled, evidencePrechecks, baseUrl, model, hasKey });

/** The server refuses a save on an older version of the settings with this code. */
const isStale = (error: unknown) => error instanceof ApiError && error.status === 409 && error.code === "draft_unavailable";

/** The server saves a pasted full address without the path it adds to each call. */
const savedAddress = (address: string) => address.trim().replace(/\/+$/, "").replace(/\/chat\/completions$/, "").replace(/\/+$/, "");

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
        error={isStale(remove.error) ? t("shell-home:savedChanges.decideAgain") : remove.isError ? t("settings.removeFailed") : undefined}
        onConfirm={() => remove.mutate(removing)} />}
      {editing && <DraftingForm access={access} saved={editing} close={() => setEditing(undefined)} />}
    </>
  );
}

function DraftingForm({ access, saved: opened, close }: { access: WorkspaceAccess; saved: DraftingSettings; close: () => void }) {
  const { t } = useTranslation("workspace-admin");
  // The settings as this form last read them; a refused save replaces them with the newer ones.
  const [saved, setSaved] = useState(opened);
  const [changes, setChanges] = useState<readonly SavedChange[]>([]);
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
  /** The refused save cleared the typed key, because a colleague changed the address it would go to. */
  const [isKeyCleared, setIsKeyCleared] = useState(false);
  const cache = useQueryClient();
  const toast = useActionToast();
  const changedEndpoint = savedAddress(baseUrl) !== saved.baseUrl;
  const dirty = enabled !== saved.enabled || evidencePrechecks !== saved.evidencePrechecks || changedEndpoint || model.trim() !== saved.model || !!apiKey;

  // Keep the key out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => {
      setChanges([]);
      return saveOverRead({
        opened: saved,
        save: (read) => saveDrafting(access, {
          enabled, evidencePrechecks, baseUrl: baseUrl.trim(), model: model.trim(), version: read.version,
          apiKey: apiKey || undefined,
        }),
        reload: () => readDrafting(access, withRequestTimeout()),
        changesForm: (newer) => merge(newer).changes.length > 0,
        isRefused: isStale,
      });
    },
    onSuccess: (result) => {
      setApiKey("");
      cache.setQueryData(draftingKey(access), result);
      void cache.invalidateQueries({ queryKey: availabilityKey(access), exact: true });
      void cache.invalidateQueries({ queryKey: precheckAvailabilityKey(access), exact: true });
      close();
      toast.done(t("settings.draftSaved"));
    },
    onError: (error) => {
      if (error instanceof RecordChangedError) showNewer(error.saved as DraftingSettings);
      if (error instanceof RecordChangedError || isStale(error)) {
        void cache.invalidateQueries({ queryKey: draftingKey(access), exact: true });
      }
    },
  });

  /** What the form holds once a colleague's newer settings are taken in. A typed key and the consent to send evidence stay with their address. */
  function merge(newer: DraftingSettings) {
    const onOrOff = (value: boolean) => t(value ? "settings.on" : "settings.off");
    const form: DraftingValues = {
      enabled, evidencePrechecks, baseUrl: changedEndpoint ? baseUrl.trim() : saved.baseUrl, model: model.trim(), hasKey: saved.hasKey,
    };
    const merged = mergeSavedChanges(valuesOf(saved), valuesOf(newer), form, [
      { key: "enabled", label: t("settings.enable"), show: (values) => onOrOff(values.enabled) },
      { key: "baseUrl", label: t("settings.baseUrl"), show: (values) => <bdi>{values.baseUrl || "—"}</bdi> },
      { key: "model", label: t("settings.model"), show: (values) => <bdi>{values.model}</bdi> },
      { key: "hasKey", label: t("settings.key"), show: (values) => t(values.hasKey ? "settings.keyPresent" : "settings.keyAbsent") },
    ]);
    const address = savedAddress(merged.draft.baseUrl);
    const isMovedByColleague = address !== savedAddress(form.baseUrl);
    if (address !== newer.baseUrl) merged.draft.evidencePrechecks = evidencePrechecks;
    else if (isMovedByColleague) merged.draft.evidencePrechecks = newer.evidencePrechecks;
    // The form's own key can't be read back from `hasKey`: a key typed here replaces what the colleague did with theirs.
    const list = merged.changes.map((change) => (
      apiKey && !isMovedByColleague && change.label === t("settings.key") ? { ...change, yours: null } : change
    ));
    if (newer.evidencePrechecks !== saved.evidencePrechecks || merged.draft.evidencePrechecks !== evidencePrechecks) {
      list.push({
        label: t("settings.readEvidence"), saved: onOrOff(newer.evidencePrechecks),
        ...(merged.draft.evidencePrechecks !== newer.evidencePrechecks && { yours: onOrOff(merged.draft.evidencePrechecks) }),
      });
    }
    // Nothing else explains the newer version, so the colleague replaced the key that this one would replace again.
    if (apiKey && list.length === 0 && newer.hasKey) list.push({ label: t("settings.key"), saved: t("settings.keyPresent"), yours: null });
    return { values: merged.draft, isKeyKept: !isMovedByColleague, changes: list };
  }

  function showNewer(newer: DraftingSettings) {
    const { values, isKeyKept, changes: list } = merge(newer);
    setSaved(newer);
    setEnabled(values.enabled);
    setEvidencePrechecks(values.evidencePrechecks);
    setAddress(values.baseUrl);
    setProvider(draftingProviderOf(values.baseUrl));
    setModel(values.model);
    setIsKeyCleared(!isKeyKept && !!apiKey);
    if (!isKeyKept) setApiKey("");
    setChanges(list);
  }

  const busy = save.isPending;
  const error = save.error instanceof ApiError && save.error.code === "encryption_not_configured"
    ? t("settings.encryption")
    : isStale(save.error) ? t("settings.notSaved") : t("settings.checkModel");
  const { showMissing, missingStatus } = useMissingInput(!baseUrl.trim() ? ["address", t("settings.addressNeeded")]
    : !model.trim() ? ["model", t("settings.modelNeeded")] : null);
  return (
    <FormDrawer
      cancelLabel={t("cancel")} title={t("settings.drafting")} size="wide" isDirty={dirty} isSubmitting={busy} onClose={close}
      onSubmit={() => save.mutate()} submitLabel={t("settings.save")} error={save.isError && !(save.error instanceof RecordChangedError) ? error : undefined}
      disabledReason={!dirty ? t("common:field.changeToSave") : undefined} onMissing={showMissing}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} description={isKeyCleared
        ? t(changes.some((change) => change.yours !== undefined) ? "settings.keyClearedReplaces" : "settings.keyCleared") : undefined} />}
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
