import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { guide, GuideLinks } from "../ui/GuideLinks";
import { Facts, InlineRow } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import {
  emailProviderOf, emailProviders, emailSettingsKey, readEmailSettings, removeEmailSettings, saveEmailSettings,
  testEmailSettings, type EmailProvider, type EmailRelayInput, type EmailSettings, type EmailTestResult,
} from "./emailSettings";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { SecretField } from "../ui/forms/SecretField";

const t = i18n.getFixedT(null, "shell-home");

/** The guide section with the providers' settings and the DNS records receiving servers check. */
const emailGuide = guide("notifications", "set-up-email-in-settings");

/** The ports offered for the administrator's own mail server. */
const PORTS: readonly number[] = [587, 465, 2525];

/**
 * The relay the server sends email through, when an administrator may set it up in Settings. Undefined while it
 * loads and on a server where Settings cannot (several workspaces), which keeps the server's own wording.
 */
export function useEmailSettings(access: WorkspaceAccess | undefined) {
  return useQuery({
    queryKey: access ? emailSettingsKey(access) : ["email-settings"],
    queryFn: ({ signal }) => readEmailSettings(access!, signal),
    enabled: !!access && access.role === "operator",
  });
}

/** Whether Settings sets up email here: the environment does not own it and this server lets the app change it. */
export function setsUpEmailHere(settings: EmailSettings | undefined): settings is EmailSettings {
  return !!settings && settings.source !== "environment" && settings.canChange;
}

/**
 * The Email channel's actions in Settings: Set up when nothing sends email, Edit and Remove for a relay saved here.
 * A saved password that no longer opens is said in the row, since nothing is sent until it is entered again.
 */
export function EmailChannelActions({ access, settings, onChanged }: {
  access: WorkspaceAccess;
  settings: EmailSettings;
  onChanged: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const cache = useQueryClient();
  const toast = useActionToast();
  const remove = useMutation({
    mutationFn: () => removeEmailSettings(access),
    onSuccess: (result) => {
      cache.setQueryData(emailSettingsKey(access), result);
      setRemoving(false);
      toast.done(t("notifications.emailSetup.removed"));
      afterReload(onChanged);
    },
  });
  const saved = settings.source === "app" && settings.relay;
  return (
    <>
      <InlineRow justify="end">
        <Button
          label={saved ? t("notifications.emailSetup.edit") : t("notifications.emailSetup.setUp")}
          variant="secondary"
          onClick={() => setEditing(true)}
        />
        {saved && (
          <MoreMenu
            label={t("notifications.emailSetup.actions")}
            alignment="end"
            items={[{
              label: t("notifications.emailSetup.remove"),
              variant: "destructive",
              onClick: () => { remove.reset(); setRemoving(true); },
            }]}
          />
        )}
      </InlineRow>
      {removing && (
        <ConfirmDialog
          cancelLabel={t("notifications.emailSetup.cancel")}
          title={t("notifications.emailSetup.confirmRemove")}
          description={t("notifications.emailSetup.removeConsequence")}
          actionLabel={t("notifications.emailSetup.remove")}
          isBusy={remove.isPending}
          onClose={() => setRemoving(false)}
          error={remove.isError ? t("notifications.emailSetup.removeFailed") : undefined}
          onConfirm={() => remove.mutate()}
        />
      )}
      {editing && (
        <EmailForm access={access} settings={settings} close={() => setEditing(false)} onSaved={() => afterReload(onChanged)} />
      )}
    </>
  );
}

/** The relay as one line under the channel's name: who mail comes from and through which server. */
export function emailRelaySummary(settings: EmailSettings): ReactNode {
  const relay = settings.relay;
  if (!relay) return t("notifications.emailSetup.notSetUp");
  if (relay.hasPassword && !relay.passwordOpens) return t("notifications.emailSetup.passwordLost");
  return t("notifications.emailSetup.summary", { from: relay.from, host: relay.host });
}

// A save reloads the server's mailer; read the channels again once it is back.
function afterReload(onChanged: () => void) {
  window.setTimeout(onChanged, 1500);
}

function secretLabel(provider: EmailProvider | undefined) {
  switch (provider?.secret) {
    case "apiKey": return t("notifications.emailSetup.apiKey");
    case "smtpPassword": return t("notifications.emailSetup.smtpPassword");
    case "appPassword": return t("notifications.emailSetup.appPassword");
    default: return t("notifications.emailSetup.password");
  }
}

function failureText(failure: string | null) {
  switch (failure) {
    case "unreachable": return t("notifications.emailSetup.failUnreachable");
    case "timeout": return t("notifications.emailSetup.failTimeout");
    case "rejected": return t("notifications.emailSetup.failRejected");
    case "blocked_destination": return t("notifications.emailSetup.failBlocked");
    case "no_contact_address": return t("notifications.emailSetup.failNoAddress");
    default: return t("notifications.emailSetup.failOther");
  }
}

const recordLabels = {
  get spf() { return t("notifications.emailSetup.spf"); },
  get dmarc() { return t("notifications.emailSetup.dmarc"); },
  get dkim() { return t("notifications.emailSetup.dkim"); },
};

function TestOutcome({ result }: { result: EmailTestResult }) {
  return (
    <>
      {result.sent ? (
        <Banner status="info" role="status" title={t("notifications.emailSetup.testSent", { address: result.recipient ?? "" })} />
      ) : (
        <Banner status="error" role="alert" collapsible={false} title={failureText(result.failure)} />
      )}
      {result.records.length > 0 && (
        <>
          <Text type="label">{t("notifications.emailSetup.records", { domain: result.domain })}</Text>
          <Facts placement="peek">
            {result.records.map((entry) => (
              <MetadataListItem key={entry.record} label={recordLabels[entry.record]}>
                <CheckResultBadge result={entry.outcome} />
              </MetadataListItem>
            ))}
          </Facts>
        </>
      )}
      {result.records.some((entry) => entry.outcome !== "passed") && (
        <GuideLinks isFlush guide={emailGuide} label={t("notifications.emailSetup.dnsGuide")} />
      )}
    </>
  );
}

function EmailForm({ access, settings, close, onSaved }: {
  access: WorkspaceAccess;
  settings: EmailSettings;
  close: () => void;
  onSaved: () => void;
}) {
  const saved = settings.source === "app" ? settings.relay : null;
  const [provider, setProvider] = useState<string | undefined>(() => emailProviderOf(saved) ?? "resend");
  const preset = emailProviders.find((option) => option.value === provider);
  const [host, setHost] = useState(saved?.host ?? preset?.host ?? "");
  const [port, setPort] = useState(saved?.port ?? preset?.port ?? 587);
  const [from, setFrom] = useState(saved?.from ?? "");
  const [username, setUsername] = useState(saved?.username ?? "");
  const [password, setPassword] = useState("");
  const [tested, setTested] = useState<EmailTestResult>();
  const cache = useQueryClient();
  const toast = useActionToast();

  const chooseProvider = (value: string) => {
    setProvider(value);
    setTested(undefined);
    const next = emailProviders.find((option) => option.value === value);
    // Returning to the saved provider restores its relay, so the saved password is kept.
    if (saved && emailProviderOf(saved) === value) {
      setHost(saved.host);
      setPort(saved.port);
      setUsername(saved.username ?? "");
      return;
    }
    setHost(next?.host ?? next?.hostHint ?? "");
    setPort(next?.port ?? 587);
    setUsername("");
  };

  // A saved port stays on offer, also one the provider no longer lists.
  const offered = preset?.ports ?? PORTS;
  const ports = offered.includes(port) ? offered : [...offered, port];
  const fixedHost = preset?.host !== undefined;
  const fixedUser = preset?.username;
  const effectiveUser = fixedUser ?? username.trim();
  // The server keeps a saved password only for the host and user name it was saved for.
  const keepsPassword = !!saved?.hasPassword && saved.passwordOpens && saved.host === host.trim().toLowerCase()
    && (saved.username ?? "") === effectiveUser;
  const mustRepeatPassword = !!saved?.hasPassword && saved.passwordOpens && !keepsPassword && emailProviderOf(saved) === provider;
  const input = (): EmailRelayInput => ({
    host: host.trim(),
    port,
    from: from.trim(),
    username: effectiveUser || undefined,
    // A password without a user name is refused, and its field is hidden once the user name is empty.
    password: effectiveUser ? password || undefined : undefined,
  });
  const needsPassword = (fixedUser !== undefined || !!username.trim()) && !password && !keepsPassword;
  const complete = !!host.trim() && !!from.trim() && !needsPassword;
  const start = saved ?? { host: emailProviders[0]!.host, port: emailProviders[0]!.port, from: "", username: emailProviders[0]!.username };
  const dirty = host.trim() !== (start.host ?? "") || port !== start.port || from.trim() !== start.from
    || effectiveUser !== (start.username ?? "") || !!password;

  // Keep the password out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveEmailSettings(access, input()),
    onSuccess: (result) => {
      setPassword("");
      cache.setQueryData(emailSettingsKey(access), result);
      close();
      toast.done(t("notifications.emailSetup.saved"));
      onSaved();
    },
  });
  const test = useMutation({
    gcTime: 0,
    mutationFn: () => testEmailSettings(access, input()),
    onSuccess: setTested,
  });
  const busy = save.isPending || test.isPending;
  const error = (failure: unknown) => failure instanceof ApiError && failure.code === "encryption_not_configured"
    ? t("notifications.emailSetup.encryption")
    : failure instanceof ApiError && failure.status === 429
      ? t("notifications.emailSetup.tooManyTests")
      : t("notifications.emailSetup.invalid");
  const formError = save.isError ? error(save.error) : test.isError ? error(test.error) : undefined;

  const { showMissing, missingStatus } = useMissingInput(!host.trim() ? ["host", t("notifications.emailSetup.hostNeeded")]
    : !from.trim() ? ["from", t("notifications.emailSetup.fromNeeded")]
      : needsPassword ? ["password", t("notifications.emailSetup.passwordNeeded")] : null);
  return (
    <FormDrawer
      title={t("notifications.emailSetup.title")}
      size="wide"
      cancelLabel={t("notifications.emailSetup.cancel")}
      submitLabel={t("notifications.emailSetup.save")}
      isDirty={dirty}
      isSubmitting={save.isPending}
      isSecondarySubmitting={test.isPending}
      disabledReason={saved && !dirty ? t("common:field.changeToSave") : undefined}
      onMissing={showMissing}
      error={formError}
      onClose={close}
      onSubmit={() => save.mutate()}
      onFormChange={() => setTested(undefined)}
      secondaryActions={(
        <Button
          label={t("notifications.emailSetup.sendTest")}
          variant="secondary"
          isLoading={test.isPending}
          isDisabled={!complete || save.isPending}
          tooltip={t("notifications.emailSetup.sendTestHint")}
          onClick={() => { test.reset(); setTested(undefined); test.mutate(); }}
        />
      )}
    >
      <Selector
        label={t("notifications.emailSetup.provider")}
        value={provider}
        options={[
          ...emailProviders.map(({ value, label }) => ({
            value,
            label: value === "resend" ? t("notifications.emailSetup.recommended", { provider: label }) : label,
          })),
          { value: "other", label: t("notifications.emailSetup.otherProvider") },
        ]}
        onChange={chooseProvider}
        isRequired
        isDisabled={busy}
        labelTooltip={fixedHost ? t("notifications.emailSetup.sentThrough", { host: preset?.host }) : undefined}
      />
      {!fixedHost && (
        <TextInput
          label={t("notifications.emailSetup.host")} status={missingStatus("host")}
          value={host}
          onChange={setHost}
          placeholder={preset?.hostHint ?? "smtp.example.com"}
          isRequired
          isDisabled={busy}
        />
      )}
      {ports.length > 1 && (
        <Selector
          label={t("notifications.emailSetup.port")}
          value={String(port)}
          options={ports.map((value) => ({
            value: String(value),
            label: t(value === 465 ? "notifications.emailSetup.portTls" : "notifications.emailSetup.portStarttls", { port: value }),
          }))}
          onChange={(value) => setPort(Number(value))}
          isRequired
          isDisabled={busy}
        />
      )}
      <TextInput
        label={t("notifications.emailSetup.from")} status={missingStatus("from")}
        value={from}
        onChange={setFrom}
        placeholder={t("notifications.emailSetup.fromExample")}
        labelTooltip={t("notifications.emailSetup.fromHelp")}
        isRequired
        isDisabled={busy}
      />
      {fixedUser === undefined && (
        <TextInput
          label={t("notifications.emailSetup.username")}
          value={username}
          onChange={setUsername}
          autoComplete="off"
          isDisabled={busy}
        />
      )}
      {(fixedUser !== undefined || !!username.trim()) && (
        <SecretField
          label={secretLabel(preset)} status={missingStatus("password")}
          isSaved={keepsPassword}
          note={mustRepeatPassword ? t("common:field.secretAgain") : undefined}
          hint={providerHint(provider)}
          value={password}
          onChange={setPassword}
          isRequired={!keepsPassword}
          isDisabled={busy}
        />
      )}
      {tested && <TestOutcome result={tested} />}
    </FormDrawer>
  );
}

function providerHint(provider: string | undefined) {
  switch (provider) {
    case "resend": return t("notifications.emailSetup.hintResend");
    case "google": return t("notifications.emailSetup.hintGoogle");
    case "microsoft": return t("notifications.emailSetup.hintMicrosoft");
    case "ses": return t("notifications.emailSetup.hintSes");
    default: return undefined;
  }
}
