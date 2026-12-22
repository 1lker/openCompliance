import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { TICKET_PROVIDER_NAMES, ticketFailure } from "./text";
import {
  listTicketTargets, saveTicketConnection, TICKET_PROVIDERS, type TicketAccount, type TicketProvider, type TicketSettings,
} from "./transport";

/**
 * Connects one Linear team or Jira project (DESIGN.md pattern 1.6, form drawer) in two steps: the account, whose key
 * is tried before anything is saved, then the one place its tickets go. The server seals the key and never sends it
 * back, so an edit leaves it empty to keep what is saved.
 */
export function TicketConnectionDrawer({ access, settings, onSaved, onClose }: {
  access: WorkspaceAccess;
  settings: TicketSettings;
  onSaved: (next: TicketSettings) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const saved = settings.connection;
  const savedSite = saved?.provider === "jira" ? saved.accountName : "";
  const [provider, setProvider] = useState<TicketProvider>(saved?.provider ?? "linear");
  const [site, setSite] = useState(savedSite);
  const [email, setEmail] = useState(saved?.accountEmail ?? "");
  const [token, setToken] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [targetId, setTargetId] = useState<string>();
  const [issueTypeId, setIssueTypeId] = useState<string>();

  const jira = provider === "jira";
  const name = TICKET_PROVIDER_NAMES[provider];
  // The server uses the saved key only where it was saved for, so any other account needs its own.
  const keeps = saved?.readable === true && saved.provider === provider
    && (!jira || (site.trim() === savedSite && email.trim() === saved.accountEmail));
  const account: TicketAccount = {
    provider,
    ...(token.trim() ? { token: token.trim() } : {}),
    ...(jira ? { site: site.trim(), email: email.trim() } : {}),
  };
  const complete = (keeps || token.trim() !== "") && (!jira || (site.trim() !== "" && email.trim() !== ""));

  const targets = useMutation({
    mutationFn: () => listTicketTargets(access, account),
    onSuccess: (found) => {
      const kept = found.targets.find((target) => target.id === saved?.targetId);
      setTargetId(kept?.id);
      setIssueTypeId(kept?.issueTypes.find((kind) => kind.id === saved?.issueTypeId)?.id);
      setSubmitted(false);
    },
  });
  const save = useMutation({
    mutationFn: () => saveTicketConnection(access, {
      account, targetId: targetId ?? "", ...(jira ? { issueTypeId: issueTypeId ?? "" } : {}),
    }),
    onSuccess: onSaved,
  });

  const choices = targets.data?.targets;
  const target = choices?.find((item) => item.id === targetId);
  const required = (value: string, label: string) =>
    (submitted && value.trim() === "" ? { type: "error" as const, message: t("taskSync.enter", { name: label }) } : undefined);
  const isDirty = token !== "" || provider !== (saved?.provider ?? "linear")
    || (jira && (site !== savedSite || email !== (saved?.accountEmail ?? ""))) || (choices !== undefined && targetId !== saved?.targetId);
  const title = saved ? t("tickets.editConnection") : t("tickets.connect");

  if (choices) {
    const placeLabel = t(jira ? "tickets.project" : "tickets.team");
    return (
      <FormDrawer
        title={title}
        subtitle={targets.data?.accountName}
        stepKey="place"
        submitLabel={t("taskSync.saveConnection")}
        isSubmitting={save.isPending}
        isDirty={isDirty}
        disabledReason={choices.length === 0 ? t(jira ? "tickets.noProjects" : "tickets.noTeams") : undefined}
        error={save.error ? ticketFailure(save.error, provider, "save") : undefined}
        onBack={() => { targets.reset(); save.reset(); setSubmitted(false); }}
        onSubmit={() => {
          setSubmitted(true);
          if (!save.isPending && target && (!jira || issueTypeId)) save.mutate();
        }}
        onClose={onClose}
      >
        <Selector
          label={placeLabel}
          labelTooltip={t("tickets.placeHint")}
          placeholder={t(jira ? "tickets.chooseProject" : "tickets.chooseTeam")}
          options={choices.map((item) => ({ value: item.id, label: `${item.name} (${item.key})` }))}
          value={targetId}
          hasSearch
          onChange={(next) => { setTargetId(next); setIssueTypeId(undefined); }}
          isDisabled={save.isPending || choices.length === 0}
          status={submitted && !target ? { type: "error", message: t(jira ? "tickets.chooseProject" : "tickets.chooseTeam") } : undefined}
        />
        {jira && target && (
          <Selector
            label={t("tickets.issueType")}
            placeholder={t("tickets.chooseIssueType")}
            options={target.issueTypes.map((kind) => ({ value: kind.id, label: kind.name }))}
            value={issueTypeId}
            onChange={setIssueTypeId}
            isDisabled={save.isPending}
            status={submitted && !issueTypeId ? { type: "error", message: t("tickets.chooseIssueType") } : undefined}
          />
        )}
      </FormDrawer>
    );
  }

  return (
    <FormDrawer
      title={title}
      stepKey="account"
      submitLabel={t("tickets.continue")}
      isSubmitting={targets.isPending}
      isDirty={isDirty}
      error={targets.error ? ticketFailure(targets.error, provider, "save")
        : settings.canSaveSecrets ? undefined : t("connectors.theServerHasNoEncryptionSecretSo")}
      onSubmit={() => {
        setSubmitted(true);
        if (!targets.isPending && complete) targets.mutate();
      }}
      onClose={onClose}
    >
      <RadioList label={t("tickets.tracker")} value={provider} isDisabled={targets.isPending}
        onChange={(next) => { setProvider(next as TicketProvider); setToken(""); setSubmitted(false); targets.reset(); }}>
        {TICKET_PROVIDERS.map((id) => <RadioListItem key={id} value={id} label={TICKET_PROVIDER_NAMES[id]} />)}
      </RadioList>
      <FormSection title={t("providers.common.credentials")} description={t("connectors.keysAreEncryptedOnTheServerAnd")}>
        {jira && (
          <>
            <TextInput label={t("tickets.site")} labelTooltip={t("tickets.siteHint")} value={site} onChange={setSite}
              autoComplete="off" isDisabled={targets.isPending} status={required(site, t("tickets.site"))} />
            <TextInput label={t("tickets.email")} labelTooltip={t("tickets.emailHint")} type="email" value={email} onChange={setEmail}
              autoComplete="off" isDisabled={targets.isPending} status={required(email, t("tickets.email"))} />
          </>
        )}
        <TextInput
          label={t(`tickets.token.${provider}`, { name })}
          labelTooltip={t(`tickets.tokenHint.${provider}`)}
          description={keeps ? t("taskSync.savedLeaveEmptyToKeep") : undefined}
          type="password"
          autoComplete="off"
          value={token}
          onChange={setToken}
          isOptional={keeps}
          isDisabled={targets.isPending}
          status={keeps ? undefined : required(token, t(`tickets.token.${provider}`))}
        />
      </FormSection>
    </FormDrawer>
  );
}
