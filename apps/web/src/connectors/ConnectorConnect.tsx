import { useTranslation } from "react-i18next";
import { connectorText } from "./connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, FoldedRows, InlineRow, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  certificateSettings,
  readAgainAfterConnectorReload,
  readAgainNow,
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
import type { ConnectionEdit } from "./connectionMenu";
import {
  freeProject, isRemovableProject, NO_PROJECT_EDITS, projectFields, projectOf, removedProjectChanges, withoutProject,
  withProject, type ProjectEdits,
} from "./hetznerProjects";
import { useConnectionRemoval } from "./useConnectionRemoval";
import { NoEncryptionSecretBanner } from "./NoEncryptionSecretBanner";
import { providerDisplay } from "./providerDisplay";
import { connectorRedirectPath, serverSetupQueryOptions } from "./serverSetup";
import type { ConnectorProvider } from "./transport";
import { SecretField } from "../ui/forms/SecretField";

/** Let the connection header arrange setup actions alongside any provider-specific action. */
export const SetupActionsContext = createContext<((actions: ReactNode) => void) | undefined>(undefined);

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

/** Why the server would not take the edited settings, as it says it for settings it refused at its start. */
function refusedReason(failure: unknown): string | undefined {
  const payload = failure instanceof ApiError ? failure.payload : undefined;
  return isRecord(payload) && typeof payload.reason === "string" ? payload.reason : undefined;
}

/** The text that asks for a saved secret again. HiBob has no address: its token belongs to the service user. */
function secretAgainKey(provider: ConnectorProvider) {
  return provider === "hibob" ? "connectors.hibobNeedsToken" : "connectors.enterTheSecretAgainForTheNewAddress";
}

/** What a refused save or switch says, by the server's error code. */
function failureMessage(failure: unknown, fallback: string, provider: ConnectorProvider, fields: readonly ConnectorSettingField[] = []): string {
  switch (apiErrorCode(failure)) {
    case "connector_settings_refused": {
      const reason = refusedReason(failure);
      return reason === undefined ? fallback : refusalText(reason, fields);
    }
    case "secret_reference_unverified":
      return connectorText("connectors.replacementUnverified");
    case "connector_private_key_unusable":
      return connectorText("connectors.privateKeyUnusable");
    case "connector_scope_changed":
      return connectorText("connectors.connectionChanged");
    case "connector_setting_set_by_environment":
      return connectorText("connectors.theServerSetsOneOfTheseSettings");
    case "connector_secret_required":
      return connectorText(secretAgainKey(provider));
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
function fieldDescription(field: ConnectorSettingField, name: string, isRemoved: boolean): string {
  const notes = [field.hint ? connectorText(`connectors.fields.${name}.hint`, { defaultValue: field.hint }) : ""];
  if (field.source === "environment") notes.push(connectorText("connectors.setOnTheServerSoItIs"));
  else if (isRemoved) notes.push(connectorText("connectors.savedValueRemovedWhenYouSave"));
  // A hint has no closing period of its own, so one is added before the note that follows it.
  return notes.filter((note) => note.length > 0).map((note, index, all) => index < all.length - 1 && !/[.!?。]$/.test(note) ? `${note}.` : note).join(" ");
}

/** A saved secret the connector works without: the only kind the form offers to remove. */
function isRemovable(field: ConnectorSettingField): boolean {
  return field.secret && field.optional && field.source === "app";
}

/**
 * The changes a submit sends: each field whose entry differs from what the server holds. A secret left empty keeps its
 * saved value, unless the administrator chose to remove it.
 */
function changesOf(fields: readonly ConnectorSettingField[], draft: Draft, removed: ReadonlySet<string>): ConnectorSettingChange[] {
  const changes: ConnectorSettingChange[] = [];
  for (const field of fields) {
    if (field.source === "environment") continue;
    const entered = (draft[field.key] ?? "").trim();
    if (field.secret) {
      if (removed.has(field.key) && isRemovable(field)) changes.push({ key: field.key, value: null });
      else if (entered !== "") changes.push({ key: field.key, value: entered });
      continue;
    }
    const saved = field.value ?? "";
    if (entered === saved) continue;
    changes.push({ key: field.key, value: entered === "" ? null : entered });
  }
  return changes;
}

/** Whether the form holds a value for the field after this submit: one entered now, or a saved one that is not being removed. */
function isFilled(field: ConnectorSettingField, draft: Draft, removed: ReadonlySet<string>): boolean {
  // A removed field's box is disabled: text typed before the removal is not sent.
  if (removed.has(field.key) && isRemovable(field)) return false;
  return (draft[field.key] ?? "").trim() !== "" || field.source !== "unset";
}

/**
 * The fields of which the connector needs one (an API key or an OAuth app, a client secret or a certificate). A form
 * that names neither a required field nor alternatives needs one of its secrets, as the server counts it.
 */
function alternativesOf(fields: readonly ConnectorSettingField[]): ConnectorSettingField[] {
  const named = fields.filter((field) => field.alternative);
  if (named.length > 0 || fields.some((field) => !field.optional)) return named;
  return fields.filter((field) => field.secret);
}

/** One address in the form the server compares: an empty GitHub address is github.com. */
function comparedAddress(key: string, value: string): string {
  if (key !== GITHUB_URL) return value.trim();
  const address = value.trim().replace(/\/+$/, "").toLowerCase();
  return address === GITHUB_COM ? "" : address;
}

/** The settings this submit changes that decide which server receives the saved secrets. */
function movingFieldsOf(fields: readonly ConnectorSettingField[], draft: Draft): ConnectorSettingField[] {
  return fields.filter((field) => {
    if (field.movesSecrets !== true) return false;
    const entered = draft[field.key] ?? "";
    return field.secret ? entered.trim() !== "" : comparedAddress(field.key, entered) !== comparedAddress(field.key, field.value ?? "");
  });
}

/** The saved secrets that go to another address with this submit, so the administrator enters them again. */
function movedSecretsOf(fields: readonly ConnectorSettingField[], draft: Draft, removed: ReadonlySet<string>): ConnectorSettingField[] {
  if (movingFieldsOf(fields, draft).length === 0) return [];
  return fields.filter((field) => field.secret && !field.movesSecrets && field.source === "app"
    && !(removed.has(field.key) && isRemovable(field)));
}

/** Public identifiers that are replaced together with the key they belong to. */
const PAIRED_IDENTIFIERS: ReadonlySet<string> = new Set(["OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "OPEN_COMPLIANCE_OCI_FINGERPRINT"]);

/**
 * Whether these changes only replace saved keys of the same account. The server tries those before it saves them; the
 * provider is first asked about any other change by the run after the save.
 */
function onlyReplacesKeys(fields: readonly ConnectorSettingField[], changes: readonly ConnectorSettingChange[]): boolean {
  const isSavedKey = (key: string) => !certificateSettings.has(key)
    && fields.some((field) => field.key === key && field.secret && field.source === "app");
  return changes.some((change) => isSavedKey(change.key))
    && changes.every((change) => change.value !== null && (isSavedKey(change.key) || PAIRED_IDENTIFIERS.has(change.key)));
}

/** The fields a connected account takes a new credential through: what names the account itself stays as it is. */
const CREDENTIAL_IDENTIFIERS: ReadonlySet<string> = new Set([
  "OPEN_COMPLIANCE_JUMPCLOUD_REGION",
  "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID",
  "OPEN_COMPLIANCE_RENDER_ORG_ID",
  "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
]);

const GITHUB_URL = "OPEN_COMPLIANCE_GITHUB_URL";

/** The address an empty GitHub address stands for. */
const GITHUB_COM = "https://github.com";

/** What only a GitHub at its own address needs; most people connect github.com, so the form folds these. */
const GITHUB_ENTERPRISE_FIELDS: ReadonlySet<string> = new Set([GITHUB_URL, "OPEN_COMPLIANCE_GITHUB_CA_FILE"]);

/** The two ways Zendesk signs in, each with fields of its own. */
type ZendeskMethod = "oauth" | "token";

const ZENDESK_SUBDOMAIN = "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN";

function zendeskMethodOf(field: ConnectorSettingField): ZendeskMethod {
  return field.key.includes("_CLIENT_") ? "oauth" : "token";
}

/** The fields still empty after this submit: each required one, and every alternative when none of them is filled. */
function missingOf(fields: readonly ConnectorSettingField[], draft: Draft, removed: ReadonlySet<string>): ConnectorSettingField[] {
  const alternatives = alternativesOf(fields);
  const needsAlternative = alternatives.length > 0 && !alternatives.some((field) => isFilled(field, draft, removed));
  return fields.filter((field) => alternatives.includes(field)
    ? needsAlternative
    : !field.optional && field.source === "unset" && (draft[field.key] ?? "").trim() === "");
}

/**
 * The Connect action of a connector the server has not connected (DESIGN.md pattern 1.6, form drawer): an administrator
 * enters the account details and keys, the server seals the secrets with its encryption secret and loads its connectors
 * again. A secret is never sent back to the browser; the form says only that one is saved. The connector can also be
 * turned off here, which keeps it off even when the server's environment sets it up. With `edit` it is the same form
 * over what is saved, opened from the connection's menu.
 */
export function ConnectorConnect({ provider, access, edit, onEditClose, onEditSaved }: {
  provider: ConnectorProvider;
  access: WorkspaceAccess;
  edit?: ConnectionEdit;
  onEditClose?: () => void;
  /** Runs once the server uses the saved values, with the settings that changed. */
  onEditSaved?: (keys: readonly string[]) => void;
}) {
  const editing = edit !== undefined;
  // Only a connector that reads its account now has a connection the save must keep.
  const replacing = edit === "connection" || edit === "credentials";
  const { t, i18n } = useTranslation("evidence-connectors");
  const label = providerDisplay[provider].label;
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const settings = useQuery(connectorSettingsQueryOptions(access, provider));
  const redirectPath = connectorRedirectPath(provider);
  const server = useQuery({ ...serverSetupQueryOptions(access), enabled: redirectPath !== null });
  // The server's own origin is the one it sends to the provider; until it is read, nothing is shown rather than a guess.
  const redirectAddress = redirectPath !== null && server.data ? server.data.origin + redirectPath : undefined;
  const [isOpen, setIsOpenState] = useState(editing);
  // A save waits for the server to load its connectors again; by then the drawer may have been closed.
  const openNow = useRef(editing);
  // The wait stops when the page goes away.
  const waiting = useRef<AbortController | null>(null);
  useEffect(() => () => waiting.current?.abort(), []);
  const [draft, setDraft] = useState<Draft>(() => editing ? draftOf(settings.data?.fields ?? []) : {});
  // Saved secrets the administrator chose to remove with this save.
  const [removed, setRemoved] = useState<ReadonlySet<string>>(new Set());
  const [zendeskMethod, setZendeskMethod] = useState<ZendeskMethod | null>(null);
  // The projects of a Hetzner connection the administrator added or took out with this save.
  const [projects, setProjects] = useState<ProjectEdits>(NO_PROJECT_EDITS);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState("");
  // Null until somebody folds or unfolds it: it then shows when one of its fields has a value.
  const [enterpriseOpen, setEnterpriseOpen] = useState<boolean | null>(null);

  function setIsOpen(next: boolean) {
    openNow.current = next;
    setIsOpenState(next);
    if (next) return;
    // The closed drawer stays in the page, and a key typed into it must not.
    const secrets = new Set(settings.data?.fields.filter((field) => field.secret).map((field) => field.key));
    setDraft((entered) => Object.fromEntries(Object.entries(entered).filter(([key]) => !secrets.has(key))));
    onEditClose?.();
  }

  /** A refusal may be about a field inside the fold, so a filled one is shown under it. */
  function refuse(reason: string, changes: readonly ConnectorSettingChange[]) {
    setError(reason);
    const isFilled = (field: ConnectorSettingField) => field.source !== "unset" || changes.some((change) => change.key === field.key);
    if (settings.data?.fields.some((field) => GITHUB_ENTERPRISE_FIELDS.has(field.key) && isFilled(field))) setEnterpriseOpen(true);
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
      const saved = await saveConnectorSettings(access, provider, changes, replacing);
      waiting.current = new AbortController();
      const reloaded = await settingsAfterReload(access, provider, saved.loadedAt, waiting.current.signal);
      // The page shows the edited account as the form closes, not the former one for a moment more.
      if (editing && reloaded && !reloaded.refusal) await readAgainNow(queryClient);
      return { next: reloaded ?? saved, reloaded: reloaded !== undefined };
    },
    onSuccess: ({ next, reloaded }, changes) => {
      // The removals were saved: a field the server then refuses must be free to fill in again.
      setRemoved(new Set());
      setProjects(NO_PROJECT_EDITS);
      readAgainAfterReload(next);
      // Only a read after the server loaded its connectors again says whether it took these settings.
      if (reloaded && next.refusal) {
        const reason = `${t("connectors.theServerCouldNotStart", { name: label })}: ${refusalText(next.refusal, next.fields)}`;
        if (!openNow.current) toast.failed(reason);
        else refuse(reason, changes);
        return;
      }
      setIsOpen(false);
      toast.done(replacing ? t("connectors.connectionSaved", { name: label })
        : editing ? t("connectors.credentialsChanged") : t("connectors.settingsSavedTheServerIsConnectingIt", { name: label }));
      onEditSaved?.(changes.map((change) => change.key));
    },
    onError: (failure, changes) => refuse(failureMessage(failure, t("connectors.settingsCouldNotBeSaved", { name: label }), provider, settings.data?.fields), changes),
  });

  const turn = useMutation({
    mutationFn: async (on: boolean) => {
      // Already on, turned on from another page: the server then loads nothing again, so there is nothing to wait for.
      const before = on ? await queryClient.fetchQuery({ ...connectorSettingsQueryOptions(access, provider), staleTime: 0 }).catch(() => undefined) : undefined;
      const next = await switchConnector(access, provider, on);
      if (!on || missingOf(next.fields, {}, new Set()).length > 0) return next;
      if (before && !before.turnedOff) {
        await readAgainNow(queryClient);
        return next;
      }
      // It still has what it needs to connect. The page waits until it can show the connection, instead of offering
      // Connect for a moment and closing the form somebody opened meanwhile.
      waiting.current = new AbortController();
      const reloaded = await settingsAfterReload(access, provider, next.loadedAt, waiting.current.signal);
      if (reloaded) await readAgainNow(queryClient);
      return reloaded ?? next;
    },
    onSuccess: (next, on) => {
      readAgainAfterReload(next);
      toast.done(on ? t("connectors.turnedOn", { name: label }) : t("connectors.turnedOffItsTestsStopRunning", { name: label }));
    },
    onError: (failure, on) => toast.failed(failureMessage(failure, on ? t("connectors.turnOnFailed", { name: label }) : t("connectors.couldNotBeTurnedOff", { name: label }), provider)),
  });

  const setActions = useContext(SetupActionsContext);
  const { isSaved, ask: askRemoval, dialog: removalDialog } = useConnectionRemoval(access, provider);
  const canRemove = !editing && isSaved;
  const removeLabel = t("connections.remove", { ns: "workspace-admin" });
  const { mutate: switchConnectorState, isPending: switching } = turn;
  const fields = settings.status === "success" ? settings.data.fields : undefined;
  const turningOn = switching && turn.variables === true;
  const turnedOff = settings.data?.turnedOff || turningOn;
  const connectLabel = t("connectors.connectDetail");
  const connectName = t("connectors.connect", { name: label });
  const turnOffLabel = t("connectors.turnOff");
  const open = useCallback(() => {
    setZendeskMethod(null);
    setDraft(draftOf(fields ?? []));
    setRemoved(new Set());
    setProjects(NO_PROJECT_EDITS);
    setSubmitted(false);
    setError("");
    setEnterpriseOpen(null);
    openNow.current = true;
    setIsOpenState(true);
  }, [fields]);

  useLayoutEffect(() => {
    if (!setActions || editing || !fields || turnedOff) return;
    setActions(
      <>
        {canRemove && <Button label={removeLabel} variant="secondary" onClick={() => askRemoval(false)} />}
        <Button label={turnOffLabel} variant="secondary" isLoading={switching} onClick={() => switchConnectorState(false)} />
        <Button label={connectLabel} aria-label={connectName} variant="primary" onClick={open} isDisabled={switching} />
      </>,
    );
    return () => setActions(null);
  }, [askRemoval, canRemove, removeLabel, connectLabel, connectName, fields, open, editing, setActions, switchConnectorState, switching, turnOffLabel, turnedOff]);

  if (settings.status !== "success") return null;
  const isZendesk = provider === "zendesk";
  const savedMethodField = isZendesk ? settings.data.fields.find((field) => field.key !== ZENDESK_SUBDOMAIN && field.source !== "unset") : undefined;
  const savedMethod = savedMethodField && zendeskMethodOf(savedMethodField);
  // An unfinished set-up keeps its method, and so does one the server's environment gives.
  const methodPinned = savedMethodField !== undefined && (!editing || savedMethodField.source === "environment");
  const method = (methodPinned ? savedMethod : zendeskMethod ?? savedMethod) ?? "oauth";
  const switchesMethod = savedMethod !== undefined && method !== savedMethod;
  const hasProjects = provider === "hetzner";
  const savedFields = settings.data.fields;
  const current = hasProjects ? {
    ...settings.data,
    fields: projectFields(savedFields, projects, editing),
  } : edit === "credentials" ? {
    ...settings.data,
    fields: settings.data.fields.filter((field) => CREDENTIAL_IDENTIFIERS.has(field.key) || (field.secret && field.source === "app")),
  } : isZendesk ? {
    ...settings.data,
    fields: settings.data.fields.filter((field) => field.key === ZENDESK_SUBDOMAIN || zendeskMethodOf(field) === method)
      .map((field) => ({ ...field, optional: false, alternative: false })),
  } : settings.data;

  /** What the form sends: with another way to sign in, what the former one had saved goes. */
  function changes(): ConnectorSettingChange[] {
    const entered = changesOf(current.fields, draft, removed);
    if (hasProjects) return [...entered, ...removedProjectChanges(savedFields, projects)];
    if (!switchesMethod) return entered;
    const left = settings.data?.fields.filter((field) => field.key !== ZENDESK_SUBDOMAIN && field.source === "app" && zendeskMethodOf(field) !== method) ?? [];
    return [...entered, ...left.map((field) => ({ key: field.key, value: null }))];
  }

  const moved = editing ? movedSecretsOf(current.fields, draft, removed) : [];
  // A certificate authority alone moves them too, at the same address.
  const movedText = movingFieldsOf(current.fields, draft).every((field) => certificateSettings.has(field.key))
    ? "connectors.enterTheSecretAgainForTheNewCertificate" as const
    : secretAgainKey(provider);
  const unentered = () => [
    ...missingOf(current.fields, draft, removed),
    ...moved.filter((field) => (draft[field.key] ?? "").trim() === ""),
  ];

  const nextProject = hasProjects ? freeProject(savedFields, projects) : undefined;

  /** Shows or takes out one project; its fields start empty when it comes back. */
  function editProject(project: number, next: ProjectEdits) {
    const keys = savedFields.filter((field) => projectOf(field) === project).map((field) => [field.key, ""]);
    setDraft((before) => ({ ...before, ...Object.fromEntries(keys) }));
    setProjects(next);
    setSubmitted(false);
    setError("");
  }

  function submit() {
    setSubmitted(true);
    if (save.isPending || unentered().length > 0) return;
    const sent = changes();
    if (sent.length === 0) {
      setIsOpen(false);
      return;
    }
    if (!current.canSaveSecrets && sent.some((change) => change.value !== null && current.fields.find((field) => field.key === change.key)?.secret)) {
      refuse(t("connectors.theServerHasNoEncryptionSecretSo"), sent);
      return;
    }
    setError("");
    save.mutate(sent);
  }

  if (turnedOff) {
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
          {canRemove && <Button label={removeLabel} variant="secondary" onClick={() => askRemoval(false)} />}
        </Actions>
        {removalDialog}
      </ContentStack>
    );
  }

  const isDirty = isOpen && changes().length > 0;
  const isTriedAfterSave = edit === "connection" && !hasProjects && isDirty && !onlyReplacesKeys(settings.data.fields, changes());
  const missing = new Set(submitted ? unentered().map((field) => field.key) : []);

  const problems = (
    <>
      {/* A saved key the server cannot open reads as missing, so the refusal would blame the key instead of the cause. */}
      {current.refusal && current.unreadable.length === 0 && (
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

  const alternatives = alternativesOf(current.fields);
  const alternativeNames = new Intl.ListFormat(i18n.language, { type: "disjunction" }).format(
    alternatives.map((field) => t(`connectors.fields.${field.key.slice("OPEN_COMPLIANCE_".length)}.label`, { defaultValue: field.label })),
  );

  const folded = current.fields.filter((field) => GITHUB_ENTERPRISE_FIELDS.has(field.key));

  const renderField = (field: ConnectorSettingField) => {
    const name = field.key.slice("OPEN_COMPLIANCE_".length);
    const label = t(`connectors.fields.${name}.label`, { defaultValue: field.label });
    const isRemoved = removed.has(field.key);
    const isAlternative = alternatives.includes(field);
    // The message names every alternative, so only the first one carries it.
    const namesAlternatives = alternatives.find((other) => missing.has(other.key)) === field;
    const isMoved = moved.includes(field);
    const shared = {
      label,
      description: isMoved ? t(movedText) : fieldDescription(field, name, isRemoved),
      value: isRemoved ? "" : draft[field.key] ?? "",
      onChange: (value: string) => setDraft((before) => ({ ...before, [field.key]: value })),
      // One of the alternatives is needed, so none of them reads "Optional".
      isOptional: !isMoved && ((field.optional && !isAlternative) || (field.secret && field.source === "app")),
      isDisabled: save.isPending || field.source === "environment" || isRemoved,
      status: missing.has(field.key) && (!isAlternative || namesAlternatives)
        ? { type: "error" as const, message: isAlternative ? t("connectors.fillInOneOf", { names: alternativeNames }) : t("common:field.fillIn", { name: label }) }
        : undefined,
    };
    const { description, ...rest } = shared;
    const isKept = field.source === "app" && !isRemoved && !isMoved;
    const secret = {
      ...rest,
      isSaved: isKept || field.source === "environment",
      hint: description,
      note: isKept || field.source === "unset" ? undefined : description,
    };
    // A connector that takes one of two credentials refuses both: the saved one must be removable here.
    const project = hasProjects ? projectOf(field) : undefined;
    const projectName = project === undefined ? "" : (draft[`OPEN_COMPLIANCE_HETZNER_PROJECT_${project}`] ?? "").trim() || formatNumber(project);
    const removal = project !== undefined ? field.secret && isRemovableProject(savedFields, project) && (
      <Actions>
        <Button
          label={t("connectors.removeProject", { name: projectName })}
          variant="secondary"
          isDisabled={save.isPending}
          onClick={() => editProject(project, withoutProject(savedFields, projects, project))}
        />
      </Actions>
    ) : isRemovable(field) && (
      <Actions>
        <Button
          label={isRemoved ? t("connectors.keepTheSavedValue") : t("connectors.removeTheSavedValue")}
          aria-label={isRemoved ? t("connectors.keepTheSavedValueOf", { name: label }) : t("connectors.removeTheSavedValueOf", { name: label })}
          variant="secondary"
          isDisabled={save.isPending}
          onClick={() => setRemoved((before) => {
            const next = new Set(before);
            if (!next.delete(field.key)) next.add(field.key);
            return next;
          })}
        />
      </Actions>
    );
    if (!isMultilineSecret(field)) {
      const input = field.secret
        ? <SecretField key={field.key} {...secret} />
        : <TextInput key={field.key} {...shared} type="text" autoComplete="off" />;
      return removal ? <TightStack key={field.key}>{input}{removal}</TightStack> : input;
    }
    return (
      <TightStack key={field.key}>
        <SecretField {...secret} isMultiline />
        {removal}
        <SecretFileButton
          label={label}
          isDisabled={shared.isDisabled}
          onRead={shared.onChange}
          onFailed={() => setError(t("connectors.fileCouldNotBeRead", { name: label }))}
        />
      </TightStack>
    );
  };

  const drawer = (
      <FormDrawer
        isOpen={isOpen}
        title={edit === "connection" ? t("connectors.editConnection") : editing ? t("connectors.changeCredentials") : connectName}
        submitLabel={edit === "connection" ? t("connectors.saveConnection") : editing ? t("connectors.saveCredentials") : t("connectors.saveAndConnect")}
        isSubmitting={save.isPending}
        isDirty={isDirty}
        error={error || undefined}
        onSubmit={submit}
        onClose={() => setIsOpen(false)}
      >
        {!current.canSaveSecrets && current.fields.some((field) => field.secret && field.source !== "environment") && (
          <NoEncryptionSecretBanner />
        )}
        {redirectAddress && (
          // The provider sends people back only to an address registered with it, so the address is here, where the
          // client ID and secret it belongs to are entered.
          <ContentStack>
            <Text as="p" color="secondary">{t("connectors.addThisRedirectAddressToTheApp", { name: label })}</Text>
            <Code>{redirectAddress}</Code>
          </ContentStack>
        )}
        <FormSection title={t("providers.common.credentials")} description={t("connectors.keysAreEncryptedOnTheServerAnd")}>
        {isZendesk && (
          <InlineRow role="group" aria-label={t("connectors.zendeskMethod")}>
            {(["oauth", "token"] as const).map((value) => (
              <ToggleButton
                key={value}
                label={value === "oauth" ? t("connectors.zendeskOAuth") : t("connectors.apiToken")}
                isPressed={method === value}
                isDisabled={save.isPending || methodPinned}
                onPressedChange={(pressed) => {
                  if (!pressed) return;
                  setZendeskMethod(value);
                  setSubmitted(false);
                  setError("");
                  setDraft((before) => ({ ...draftOf(settings.data.fields), [ZENDESK_SUBDOMAIN]: before[ZENDESK_SUBDOMAIN] ?? "" }));
                }}
              />
            ))}
          </InlineRow>
        )}
        {current.fields.filter((field) => !folded.includes(field)).map(renderField)}
        {folded.length > 0 && (
          <FoldedRows
            label={t("connectors.githubEnterprise")}
            isOpen={enterpriseOpen ?? folded.some((field) => field.source !== "unset")}
            onOpenChange={setEnterpriseOpen}
          >
            <ContentStack>{folded.map(renderField)}</ContentStack>
          </FoldedRows>
        )}
        {nextProject !== undefined && (
          <Actions>
            <Button
              label={t("connectors.addProject")}
              variant="secondary"
              isDisabled={save.isPending}
              onClick={() => editProject(nextProject, withProject(projects, nextProject))}
            />
          </Actions>
        )}
        {isTriedAfterSave && <Text as="p" color="secondary">{t("connectors.triedAfterSave")}</Text>}
        </FormSection>
      </FormDrawer>
  );

  if (editing) return drawer;

  return (
    <>
      {problems}
      {drawer}
      {!editing && removalDialog}
    </>
  );
}
