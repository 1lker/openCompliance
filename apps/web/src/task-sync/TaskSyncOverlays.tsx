import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { NoEncryptionSecretBanner } from "../connectors/NoEncryptionSecretBanner";
import type { ApiError } from "../shared/apiError";
import { FormSection } from "../ui/forms/FormSection";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type {
  TaskSyncProvider, TaskSyncRecord, TaskSyncRecordKind, TaskSyncSave, TaskSyncSettings, TaskSyncUser,
} from "./transport";

type FieldStatus = { type: "error"; message: string } | undefined;

/** The connection's own values: what the form keeps apart from the people and the linked records. */
export type ConnectionValues = Pick<TaskSyncSave, "token" | "secret" | "openState" | "doneState" | "team">;

/**
 * Connects or edits one provider (DESIGN.md pattern 1.6, form drawer): the credential that may update linked records
 * and the secret that signs the provider's deliveries. The server seals both and never sends them back, so an edit
 * leaves them empty to keep what is saved.
 */
export function ConnectionDrawer({ provider, name, settings, busy, error, onSave, onClose }: {
  provider: TaskSyncProvider;
  name: string;
  settings: TaskSyncSettings;
  busy: boolean;
  error: string;
  onSave: (values: ConnectionValues) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const saved = settings[provider];
  // Saved secrets the server can no longer open cannot be kept: both are entered again.
  const keeps = saved !== undefined && saved.readable;
  const tracker = provider !== "slack";
  const [token, setToken] = useState("");
  const [secret, setSecret] = useState("");
  const [openState, setOpenState] = useState(settings.linear?.openState ?? "");
  const [doneState, setDoneState] = useState(settings.linear?.doneState ?? "");
  const [team, setTeam] = useState(settings.slack?.team ?? "");
  const [submitted, setSubmitted] = useState(false);

  const entered = {
    token: token.trim(), secret: secret.trim(), openState: openState.trim(), doneState: doneState.trim(), team: team.trim(),
  };
  const required = (value: string, label: string): FieldStatus =>
    (submitted && value === "" ? { type: "error", message: t("taskSync.enter", { name: label }) } : undefined);
  const secretStatus: FieldStatus = submitted && entered.secret !== "" && entered.secret.length < 16
    ? { type: "error", message: t("taskSync.secretTooShort") }
    : keeps ? undefined : required(entered.secret, t("taskSync.signingSecret"));
  const sameStates: FieldStatus = submitted && entered.doneState !== "" && entered.doneState === entered.openState
    ? { type: "error", message: t("taskSync.statesMustDiffer") }
    : required(entered.doneState, t("taskSync.doneState"));
  const kept = keeps ? t("taskSync.savedLeaveEmptyToKeep") : undefined;

  function submit() {
    setSubmitted(true);
    if (busy) return;
    if (!keeps && (entered.secret === "" || (tracker && entered.token === ""))) return;
    if (entered.secret !== "" && entered.secret.length < 16) return;
    if (provider === "linear" && (entered.openState === "" || entered.doneState === "" || entered.openState === entered.doneState)) return;
    if (provider === "slack" && entered.team === "") return;
    onSave({
      ...(tracker && entered.token !== "" ? { token: entered.token } : {}),
      ...(entered.secret !== "" ? { secret: entered.secret } : {}),
      ...(provider === "linear" ? { openState: entered.openState, doneState: entered.doneState } : {}),
      ...(provider === "slack" ? { team: entered.team } : {}),
    });
  }

  const isDirty = entered.token !== "" || entered.secret !== ""
    || (provider === "linear" && (entered.openState !== (settings.linear?.openState ?? "") || entered.doneState !== (settings.linear?.doneState ?? "")))
    || (provider === "slack" && entered.team !== (settings.slack?.team ?? ""));

  return (
    <FormDrawer
      isOpen
      title={saved ? t("taskSync.editConnection", { name }) : t("taskSync.connect", { name })}
      submitLabel={saved ? t("taskSync.saveConnection") : t("taskSync.connect", { name })}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      {!settings.canSaveSecrets && <NoEncryptionSecretBanner />}
      <FormSection title={t("providers.common.credentials")} description={t("connectors.keysAreEncryptedOnTheServerAnd")}>
        {tracker && (
          <TextInput
            label={t(`taskSync.token.${provider}`)}
            labelTooltip={t(`taskSync.tokenHint.${provider}`)}
            description={kept || undefined}
            type="password"
            autoComplete="off"
            value={token}
            onChange={setToken}
            isOptional={keeps}
            isDisabled={busy}
            status={keeps ? undefined : required(entered.token, t(`taskSync.token.${provider}`))}
          />
        )}
        <TextInput
          label={t("taskSync.signingSecret")}
          labelTooltip={t(`taskSync.secretHint.${provider}`)}
          description={kept || undefined}
          type="password"
          autoComplete="off"
          value={secret}
          onChange={setSecret}
          isOptional={keeps}
          isDisabled={busy}
          status={secretStatus}
        />
      </FormSection>
      {provider === "linear" && (
        <FormSection title={t("taskSync.workflowStates")} description={t("taskSync.workflowStatesHint")}>
          <TextInput
            label={t("taskSync.openState")}
            autoComplete="off"
            value={openState}
            onChange={setOpenState}
            isDisabled={busy}
            status={required(entered.openState, t("taskSync.openState"))}
          />
          <TextInput
            label={t("taskSync.doneState")}
            autoComplete="off"
            value={doneState}
            onChange={setDoneState}
            isDisabled={busy}
            status={sameStates}
          />
        </FormSection>
      )}
      {provider === "slack" && (
        <FormSection title={t("taskSync.slackTeam")}>
          <TextInput
            label={t("taskSync.teamId")}
            labelTooltip={t("taskSync.teamIdHint")}
            autoComplete="off"
            value={team}
            onChange={setTeam}
            isDisabled={busy}
            status={required(entered.team, t("taskSync.teamId"))}
          />
        </FormSection>
      )}
    </FormDrawer>
  );
}

/** Maps one provider user to one member (two fields, a form dialog): what that user changes in the provider, the member changes here. */
export function AddPersonDialog({ access, name, mapped, busy, error, onAdd, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  name: string;
  mapped: readonly TaskSyncUser[];
  busy: boolean;
  error: string;
  onAdd: (user: TaskSyncUser) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [memberId, setMemberId] = useState("");
  const [remote, setRemote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const userId = remote.trim();
  const remoteStatus: FieldStatus = !submitted ? undefined
    : userId === "" ? { type: "error", message: t("taskSync.enter", { name: t("taskSync.userId", { name }) }) }
      : mapped.some((user) => user.remote === userId) ? { type: "error", message: t("taskSync.userAlreadyMapped") }
        : undefined;

  function submit() {
    setSubmitted(true);
    if (busy || memberId === "" || userId === "" || mapped.some((user) => user.remote === userId)) return;
    onAdd({ remote: userId, memberId });
  }

  return (
    <FormDialog
      title={t("taskSync.addPerson")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("taskSync.addPerson")}
      isSubmitting={busy}
      isDirty={memberId !== "" || userId !== ""}
      error={error || undefined}
    >
      <PersonPicker
        label={t("taskSync.member")}
        access={access}
        role="operator"
        value={memberId}
        onChange={setMemberId}
        onAuthFailure={onAccessChange}
        disabledMemberReason={(id) => (mapped.some((user) => user.memberId === id) ? t("taskSync.memberAlreadyMapped") : undefined)}
        isRequired
        isDisabled={busy}
        status={submitted && memberId === "" ? { type: "error", message: t("taskSync.chooseMember") } : undefined}
      />
      <TextInput
        label={t("taskSync.userId", { name })}
        labelTooltip={t("taskSync.userIdHint")}
        autoComplete="off"
        value={remote}
        onChange={setRemote}
        isDisabled={busy}
        status={remoteStatus}
      />
    </FormDialog>
  );
}

const recordValue = (record: { kind: TaskSyncRecordKind; id: number }) => `${record.kind}:${record.id}`;

/** Pairs one open task or corrective action with one record of the tracker (two fields, a form dialog). */
export function LinkRecordDialog({ name, linkable, linked, busy, error, onLink, onClose }: {
  name: string;
  linkable: readonly TaskSyncRecord[];
  linked: readonly { kind: TaskSyncRecordKind; id: number; remote: string }[];
  busy: boolean;
  error: string;
  onLink: (link: { kind: TaskSyncRecordKind; id: number; remote: string }) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const taken = new Set(linked.map(recordValue));
  const options = linkable.filter((record) => !taken.has(recordValue(record)));
  const [chosen, setChosen] = useState<string | null>(null);
  const [remote, setRemote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const remoteId = remote.trim();
  const record = options.find((option) => recordValue(option) === chosen);
  const remoteStatus: FieldStatus = !submitted ? undefined
    : remoteId === "" ? { type: "error", message: t("taskSync.enter", { name: t("taskSync.remoteId", { name }) }) }
      : !/^[A-Za-z0-9-]+$/.test(remoteId) ? { type: "error", message: t("taskSync.remoteIdShape") }
        : linked.some((link) => link.remote === remoteId) ? { type: "error", message: t("taskSync.remoteAlreadyLinked") }
          : undefined;

  function submit() {
    setSubmitted(true);
    if (busy || !record || !/^[A-Za-z0-9-]+$/.test(remoteId) || linked.some((link) => link.remote === remoteId)) return;
    onLink({ kind: record.kind, id: record.id, remote: remoteId });
  }

  return (
    <FormDialog
      title={t("taskSync.linkRecord")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("taskSync.linkRecord")}
      isSubmitting={busy}
      isSubmitDisabled={options.length === 0}
      disabledReason={options.length === 0 ? t("taskSync.nothingToLink") : undefined}
      isDirty={chosen !== null || remoteId !== ""}
      error={error || undefined}
    >
      <Selector
        label={t("taskSync.record")}
        labelTooltip={t("taskSync.recordHint")}
        placeholder={t("taskSync.chooseRecord")}
        options={options.map((option) => ({
          value: recordValue(option),
          label: t(`taskSync.recordOption.${option.kind}`, { title: option.title }),
        }))}
        value={chosen}
        onChange={setChosen}
        hasClear
        isDisabled={busy || options.length === 0}
        status={submitted && !record && options.length > 0 ? { type: "error", message: t("taskSync.chooseRecord") } : undefined}
      />
      <TextInput
        label={t("taskSync.remoteId", { name })}
        labelTooltip={t("taskSync.remoteIdHint")}
        autoComplete="off"
        value={remote}
        onChange={setRemote}
        isDisabled={busy}
        status={remoteStatus}
      />
    </FormDialog>
  );
}
