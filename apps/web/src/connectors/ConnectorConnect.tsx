import { useTranslation } from "react-i18next";
import { connectorText } from "./connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  readAgainAfterConnectorReload,
  connectorSettingsKey,
  connectorSettingsQueryOptions,
  isMultilineSecret,
  refusalText,
  saveConnectorSettings,
  settingsAfterReload,
  switchConnector,
  type ConnectorSettingChange,
  type ConnectorSettingField,
  type ConnectorSettings,
} from "./connectorSettings";
import { ConnectorSetupSteps, hasSetupSteps } from "./ConnectorSetupSteps";
import { providerDisplay } from "./providerDisplay";
import { connectorRedirectPath, serverSetupQueryOptions } from "./serverSetup";
import type { ConnectorProvider } from "./transport";

type Draft = Record<string, string>;

/** The largest key or certificate file the form reads; a service account key or PEM file is a few kilobytes. */
const MAX_SECRET_FILE_BYTES = 64 * 1024;

/**
 * Fills a multi-line secret (a JSON key, a PEM key or certificate) from a file on this computer, for a provider that
 * hands the key out as a download: the file is read here and sent only when the form is saved, like typed text.
 */
function SecretFileButton({ label, isDisabled, onRead, onFailed }: {
  label: string;
  isDisabled: boolean;
  onRead: (text: string) => void;
  onFailed: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const input = useRef<HTMLInputElement>(null);
  return (
    <Actions>
      <input
        ref={input}
        type="file"
        hidden
        aria-label={t("connectors.chooseFileFor", { name: label })}
        onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (!file) return;
          if (file.size > MAX_SECRET_FILE_BYTES) {
            onFailed();
            return;
          }
          file.text().then((text) => onRead(text.trim()), onFailed);
        }}
      />
      <Button
        label={t("connectors.chooseFile")}
        aria-label={t("connectors.chooseFileFor", { name: label })}
        variant="secondary"
        isDisabled={isDisabled}
        onClick={() => input.current?.click()}
      />
    </Actions>
  );
}

/** What a refused save or switch says, by the server's error code. */
function failureMessage(failure: unknown, fallback: string): string {
  switch (apiErrorCode(failure)) {
    case "connector_setting_set_by_environment":
      return connectorText("connectors.theServerSetsOneOfTheseSettings");
    case "encryption_not_configured":
      return connectorText("connectors.theServerHasNoEncryptionSecretSo");
    case "connector_unavailable":
      return connectorText("connectors.thisServerDoesNotConnectRealAccounts");
    case "invalid_request":
      return connectorText("connectors.aValueIsEmptyTooLongOr");
    default:
      return fallback;
  }
}

function draftOf(fields: readonly ConnectorSettingField[]): Draft {
  return Object.fromEntries(fields.map((field) => [field.key, field.secret ? "" : field.value ?? ""]));
}

/** What a field says under it: its hint, and where its value comes from when the app cannot change it or keeps it hidden. */
function fieldDescription(field: ConnectorSettingField, name: string): string {
  const notes = [field.hint ? connectorText(`connectors.fields.${name}.hint`, { defaultValue: field.hint }) : ""];
  if (field.source === "environment") notes.push(connectorText("connectors.setOnTheServerSoItIs"));
  else if (field.secret && field.source === "app") notes.push(connectorText("connectors.savedLeaveEmptyToKeepItOr"));
  // A hint has no closing period of its own, so one is added before the note that follows it.
  return notes.filter((note) => note.length > 0).map((note, index, all) => index < all.length - 1 && !/[.!?。]$/.test(note) ? `${note}.` : note).join(" ");
}

/** The changes a submit sends: each field whose entry differs from what the server holds. A secret left empty keeps its saved value. */
function changesOf(fields: readonly ConnectorSettingField[], draft: Draft): ConnectorSettingChange[] {
  const changes: ConnectorSettingChange[] = [];
  for (const field of fields) {
    if (field.source === "environment") continue;
    const entered = (draft[field.key] ?? "").trim();
    if (field.secret) {
      if (entered !== "") changes.push({ key: field.key, value: entered });
      continue;
    }
    const saved = field.value ?? "";
    if (entered === saved) continue;
    changes.push({ key: field.key, value: entered === "" ? null : entered });
  }
  return changes;
}

/** The required fields still empty after this submit. */
function missingOf(fields: readonly ConnectorSettingField[], draft: Draft): ConnectorSettingField[] {
  return fields.filter((field) => !field.optional && field.source === "unset" && (draft[field.key] ?? "").trim() === "");
}

/**
 * The Connect action of a connector the server has not connected (DESIGN.md pattern 1.6, form drawer): an administrator
 * enters the account details and keys, the server seals the secrets with its encryption secret and loads its connectors
 * again. A secret is never sent back to the browser; the form says only that one is saved. The connector can also be
 * turned off here, which keeps it off even when the server's environment sets it up.
 */
export function ConnectorConnect({
  provider,
  access,
  onClose,
}: {
  provider: ConnectorProvider;
  access: WorkspaceAccess;
  /**
   * Given, only the form drawer shows, open from the start, and closing or saving it calls this: the Connect of a
   * row-connect connector, opened from its row on Connectors.
   */
  onClose?: () => void;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const asDrawer = onClose !== undefined;
  const label = providerDisplay[provider].label;
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const settings = useQuery(connectorSettingsQueryOptions(access, provider));
  const redirectPath = connectorRedirectPath(provider);
  const server = useQuery({ ...serverSetupQueryOptions(access), enabled: redirectPath !== null });
  // The server's own origin is the one it sends to the provider; until it is read, nothing is shown rather than a guess.
  const redirectAddress = redirectPath !== null && server.data ? server.data.origin + redirectPath : undefined;
  const [isOpen, setIsOpenState] = useState(asDrawer);
  // A save waits for the server to load its connectors again; by then the drawer may have been closed.
  const openNow = useRef(asDrawer);
  // The wait stops when the page goes away.
  const waiting = useRef<AbortController | null>(null);
  useEffect(() => () => waiting.current?.abort(), []);
  const [draft, setDraft] = useState<Draft>({});
  const [drafted, setDrafted] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState("");
  // Opened from a row, the drawer starts from what the server holds once it has read it.
  useEffect(() => {
    if (!asDrawer || drafted || settings.status !== "success") return;
    setDraft(draftOf(settings.data.fields));
    setDrafted(true);
  }, [asDrawer, drafted, settings.status, settings.data]);

  function setIsOpen(next: boolean) {
    openNow.current = next;
    setIsOpenState(next);
    if (!next) onClose?.();
  }

  /** The server loads every connector again after a change, so every read of this workspace is read again once it has. */
  function readAgainAfterReload(next: ConnectorSettings) {
    queryClient.setQueryData(connectorSettingsKey(access, provider), next);
    readAgainAfterConnectorReload(queryClient);
  }

  const save = useMutation({
    // The save is answered before the server loads its connectors again; the drawer waits for that load, so a
    // refused value is shown here, next to what was typed, instead of the connector staying silently off.
    mutationFn: async (changes: ConnectorSettingChange[]) => {
      const saved = await saveConnectorSettings(access, provider, changes);
      waiting.current = new AbortController();
      const reloaded = await settingsAfterReload(access, provider, saved.loadedAt, waiting.current.signal);
      return { next: reloaded ?? saved, reloaded: reloaded !== undefined };
    },
    onSuccess: ({ next, reloaded }) => {
      readAgainAfterReload(next);
      // Only a read after the server loaded its connectors again says whether it took these settings.
      if (reloaded && next.refusal) {
        const reason = `${t("connectors.theServerCouldNotStart", { name: label })}: ${refusalText(next.refusal, next.fields)}`;
        // Opened from a row, the drawer shows the refusal in its own banner; on the page, that banner is behind it.
        if (!openNow.current) toast.failed(reason);
        else if (!asDrawer) setError(reason);
        return;
      }
      setIsOpen(false);
      toast.done(t("connectors.settingsSavedTheServerIsConnectingIt", { name: label }));
    },
    onError: (failure) => setError(failureMessage(failure, t("connectors.settingsCouldNotBeSaved", { name: label }))),
  });

  const turn = useMutation({
    mutationFn: (on: boolean) => switchConnector(access, provider, on),
    onSuccess: (next, on) => {
      readAgainAfterReload(next);
      toast.done(on ? t("connectors.turnedOn", { name: label }) : t("connectors.turnedOffItsTestsStopRunning", { name: label }));
    },
    onError: (failure, on) => toast.failed(failureMessage(failure, on ? t("connectors.turnOnFailed", { name: label }) : t("connectors.couldNotBeTurnedOff", { name: label }))),
  });

  if (settings.status !== "success") {
    if (!asDrawer) return null;
    return (
      <FormDrawer
        isOpen
        title={t("connectors.connect", { name: label })}
        submitLabel={t("connectors.saveAndConnect")}
        isSubmitting={false}
        isSubmitDisabled
        isDirty={false}
        error={settings.status === "error" ? t("connectors.settingsCouldNotBeRead", { name: label }) : undefined}
        onSubmit={() => undefined}
        onClose={() => setIsOpen(false)}
      >
        {null}
      </FormDrawer>
    );
  }
  const current = settings.data;

  function open() {
    setDraft(draftOf(current.fields));
    setSubmitted(false);
    setError("");
    setIsOpen(true);
  }

  function submit() {
    setSubmitted(true);
    if (save.isPending || missingOf(current.fields, draft).length > 0) return;
    const changes = changesOf(current.fields, draft);
    if (changes.length === 0) {
      setIsOpen(false);
      return;
    }
    if (!current.canSaveSecrets && changes.some((change) => current.fields.find((field) => field.key === change.key)?.secret)) {
      setError(t("connectors.theServerHasNoEncryptionSecretSo"));
      return;
    }
    setError("");
    save.mutate(changes);
  }

  if (current.turnedOff && asDrawer) {
    return (
      <FormDrawer
        isOpen={isOpen}
        title={t("connectors.connect", { name: label })}
        submitLabel={t("connectors.turnOn", { name: label })}
        isSubmitting={turn.isPending}
        isDirty={false}
        onSubmit={() => turn.mutate(true)}
        onClose={() => setIsOpen(false)}
      >
        <Banner
          status="info"
          role="status"
          title={t("connectors.isTurnedOff", { name: label })}
          description={t("connectors.itsTestsDoNotRunEvenIf")}
        />
      </FormDrawer>
    );
  }

  if (current.turnedOff) {
    return (
      <ContentStack>
        <Banner
          status="info"
          role="status"
          title={t("connectors.isTurnedOff", { name: label })}
          description={t("connectors.itsTestsDoNotRunEvenIf")}
        />
        <Actions>
          <Button label={t("connectors.turnOn", { name: label })} variant="primary" isLoading={turn.isPending} onClick={() => turn.mutate(true)} />
        </Actions>
      </ContentStack>
    );
  }

  const isDirty = isOpen && changesOf(current.fields, draft).length > 0;
  const missing = new Set(submitted ? missingOf(current.fields, draft).map((field) => field.key) : []);

  const problems = (
    <>
      {current.refusal && (
        <Banner
          status="error"
          role="status"
          title={t("connectors.theServerCouldNotStart", { name: label })}
          description={refusalText(current.refusal, current.fields)}
        />
      )}
      {current.unreadable.length > 0 && (
        <Banner
          status="error"
          role="status"
          title={t("connectors.aSavedKeyCannotBeRead")}
          description={t("connectors.secretChanged")}
        />
      )}
    </>
  );

  const drawer = (
      <FormDrawer
        isOpen={isOpen}
        title={t("connectors.connect", { name: label })}
        size={asDrawer && hasSetupSteps(provider) ? "wide" : "default"}
        submitLabel={t("connectors.saveAndConnect")}
        isSubmitting={save.isPending}
        isDirty={isDirty}
        error={error || undefined}
        onSubmit={submit}
        onClose={() => setIsOpen(false)}
      >
        {asDrawer && problems}
        {/* Opened from a Connectors list row, the drawer is all a person sees, so it carries the page's steps. */}
        {asDrawer && <ConnectorSetupSteps provider={provider} inDrawer />}
        {redirectAddress && (
          // The provider sends people back only to an address registered with it, so the address is here, where the
          // client ID and secret it belongs to are entered.
          <ContentStack>
            <Text as="p" color="secondary">{t("connectors.addThisRedirectAddressToTheApp", { name: label })}</Text>
            <Code>{redirectAddress}</Code>
          </ContentStack>
        )}
        <FormSection title={t("providers.common.credentials")} description={t("connectors.keysAreEncryptedOnTheServerAnd")}>
        {current.fields.map((field) => {
          const name = field.key.slice("OPEN_COMPLIANCE_".length);
          const label = t(`connectors.fields.${name}.label`, { defaultValue: field.label });
          const shared = {
            label,
            description: fieldDescription(field, name),
            value: draft[field.key] ?? "",
            onChange: (value: string) => setDraft((before) => ({ ...before, [field.key]: value })),
            isOptional: field.optional || (field.secret && field.source === "app"),
            isDisabled: save.isPending || field.source === "environment",
            status: missing.has(field.key) ? { type: "error" as const, message: t("connectors.enterThe", { name: i18n.language === "en" ? label.toLowerCase() : label }) } : undefined,
          };
          if (!isMultilineSecret(field)) {
            return <TextInput key={field.key} {...shared} type={field.secret ? "password" : "text"} autoComplete="off" />;
          }
          return (
            <TightStack key={field.key}>
              <TextArea {...shared} />
              <SecretFileButton
                label={label}
                isDisabled={shared.isDisabled}
                onRead={shared.onChange}
                onFailed={() => setError(t("connectors.fileCouldNotBeRead", { name: label }))}
              />
            </TightStack>
          );
        })}
        </FormSection>
      </FormDrawer>
  );

  if (asDrawer) return drawer;

  return (
    <ContentStack>
      {problems}
      <Actions>
        <Button label={t("connectors.connect", { name: label })} variant="primary" onClick={open} />
        <Button label={t("connectors.turnOff")} variant="secondary" isLoading={turn.isPending} onClick={() => turn.mutate(false)} />
      </Actions>
      {drawer}
    </ContentStack>
  );
}
