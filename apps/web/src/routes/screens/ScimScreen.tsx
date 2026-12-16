import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../../api";
import ApiTokenValueDialog from "../../api-tokens/ApiTokenValueDialog";
import { apiTokenKeys } from "../../api-tokens/queries";
import {
  createApiToken, isApiTokenRow, isExpiryChoice, revokeApiToken, type ApiTokenRow,
} from "../../api-tokens/transport";
import { requestControlPayload } from "../../controls/transport";
import { sessionScopeKey } from "../../shared/access";
import { isRecord, isTimestamp } from "../../shared/decoders";
import { createRequestId } from "../../shared/requestId";
import { withRequestTimeout } from "../../shared/timeouts";
import { DateField, toDateValue } from "../../ui/DateField";
import { DateText } from "../../ui/DateText";
import { ContentStack, Page, PageFailure, SettingRow, SettingRows, SettingsGroup } from "../../ui/layout";
import { OneTimeValueField } from "../../ui/OneTimeValueField";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";

type SyncEvent = { action: string; at: string; token: string };
function isEvent(value: unknown): value is SyncEvent {
  return isRecord(value) && typeof value.action === "string" && typeof value.token === "string" && isTimestamp(value.at);
}

async function readSettings(access: WorkspaceAccess, signal: AbortSignal) {
  const { tokens, events, expiry } = await requestControlPayload("/api/workspace/scim", access, { signal });
  if (!Array.isArray(tokens) || !tokens.every(isApiTokenRow) || !tokens.every(t => t.scopes.includes("scim"))
    || !Array.isArray(events) || !events.every(isEvent) || !isExpiryChoice(expiry)) {
    throw new Error("Invalid provisioning settings");
  }
  return { tokens, events, expiry };
}

type Dialog = { kind: "create" } | { kind: "revoke"; token: ApiTokenRow }
  | { kind: "secret"; token: ApiTokenRow; value: string };

function Provisioning({ access }: { access: WorkspaceAccess }) {
  const client = useQueryClient();
  const key = ["scim", ...sessionScopeKey(access)];
  const settings = useQuery({ queryKey: key, queryFn: ({ signal }) => readSettings(access, signal) });
  const [dialog, setDialog] = useState<Dialog>();
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState(toDateValue(""));
  const [invalidDate, setInvalidDate] = useState(false);
  const [problem, setProblem] = useState("");
  const save = useMutation({
    mutationFn: async (task: "create" | ApiTokenRow) => {
      if (task === "create" && expiry) {
        const { token, value } = await createApiToken(access, {
          name: name.trim(), scopes: ["scim"], expiresOn: expiry,
        }, createRequestId(), withRequestTimeout());
        if (!value) throw new Error("Token unavailable");
        setDialog({ kind: "secret", token, value });
      } else if (task !== "create") {
        await revokeApiToken(access, task.id, withRequestTimeout());
        setDialog(undefined);
      }
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: key, exact: true });
      void client.invalidateQueries({ queryKey: apiTokenKeys.page(access, null), exact: true });
    },
    onError: () => setProblem("Could not save the change. Refresh the token list before trying again."),
  });
  if (settings.isPending) return <WorkspacePending view="scim" />;
  if (settings.isError) return <Page type="settings"><PageFailure kind="load" title="Could not load provisioning"
    headingLevel={2} isRetrying={settings.isFetching} onRetry={() => void settings.refetch()} /></Page>;
  const { tokens, events, expiry: range } = settings.data;
  const url = new URL("/api/v1/scim/v2/" + encodeURIComponent(access.workspaceId), window.location.origin).href;
  function create() {
    setName("");
    setProblem("");
    setInvalidDate(false);
    setExpiry(toDateValue(range.defaultExpiresOn));
    setDialog({ kind: "create" });
  }
  function submit() {
    if (!name.trim()) return setProblem("Enter a token name.");
    if (invalidDate || !expiry || expiry < range.earliestExpiresOn || expiry > range.latestExpiresOn) {
      return setProblem("Choose an expiry date within the allowed range.");
    }
    save.mutate("create");
  }
  const close = () => { if (!save.isPending) setDialog(undefined); };
  const overlays = <>
    {dialog?.kind === "create" && <FormDialog title="Create SCIM token" submitLabel="Create token"
      isSubmitting={save.isPending} error={problem || undefined} onSubmit={submit} onClose={close}>
      <TextInput label="Token name" placeholder="Identity provider" value={name} hasAutoFocus isRequired
        isDisabled={save.isPending} onChange={value => setName(value ?? "")} />
      <DateField label="Expires on" value={expiry} min={toDateValue(range.earliestExpiresOn)}
        max={toDateValue(range.latestExpiresOn)} onChange={setExpiry} isDisabled={save.isPending}
        onEntryErrorChange={entry => setInvalidDate(entry !== null)} />
      <Text color="secondary">This token can create and deactivate provisioned users and change their group access.</Text>
    </FormDialog>}
    {dialog?.kind === "secret" && <ApiTokenValueDialog token={dialog.token} value={dialog.value} onClose={close} />}
    {dialog?.kind === "revoke" && <ConfirmDialog title={`Revoke ${dialog.token.name}?`}
      description="Provisioning with this token stops immediately. Existing users keep their access."
      error={problem || undefined} actionLabel="Revoke token" isBusy={save.isPending} onClose={close}
      onConfirm={() => save.mutate(dialog.token)} />}
  </>;
  return <Page type="settings" overlays={overlays}>
    <ContentStack>
      <OneTimeValueField label="SCIM 2.0 base URL" value={url} copyLabel="Copy base URL"
        copiedAnnouncement="Base URL copied" copyFailedMessage="Select the URL and copy it manually." />
      <SettingRows aria-label="Bearer tokens">
        <SettingRow label="Bearer tokens" description={tokens.length
          ? "Add a replacement before revoking an old token."
          : "Create a token and paste it into your identity provider."}
          value={<Button label="Create token" variant="primary" onClick={create} />} />
        {tokens.map(token => <SettingRow key={token.id} label={token.name}
          description={<>Expires <DateText value={token.expiresAt} /> · {token.lastUsedAt
            ? <>Last used <DateText value={token.lastUsedAt} withTime /></> : "Not used yet"}</>}
          value={<Button label="Revoke" variant="secondary" onClick={() => {
            setProblem(""); setDialog({ kind: "revoke", token });
          }} />} />)}
      </SettingRows>
      <SettingsGroup title="Group mapping">
        <SettingRows aria-label="Group access">
          <SettingRow label="Default role" value="Participant" />
          <SettingRow label="Matching group names" description="Use Compliance manager, Control owner, Contributor or Approver. Each matching group adds its permissions." />
          <SettingRow label="Deactivation" description="Removes workspace access and starts offboarding." />
        </SettingRows>
      </SettingsGroup>
      <SettingsGroup title="Recent sync events" actions={<Button label="Refresh" variant="secondary"
        isDisabled={settings.isFetching} onClick={() => void settings.refetch()} />}>
        {events.length ? <SettingRows aria-label="Provisioning activity">
          {events.map((event, i) => <SettingRow key={i} label={event.action} description={event.token}
            value={<DateText value={event.at} withTime />} />)}
        </SettingRows> : <Text color="secondary">User and group changes will appear here after the first sync.</Text>}
      </SettingsGroup>
    </ContentStack>
  </Page>;
}

export default function ScimScreen() {
  const { access, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  return access && !verifyingNavigation ? <Provisioning key={sessionKey} access={access} /> : <WorkspacePending view="scim" />;
}
