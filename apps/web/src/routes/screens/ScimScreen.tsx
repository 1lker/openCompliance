import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../../api";
import ApiTokenValueDialog from "../../api-tokens/ApiTokenValueDialog";
import { apiTokenKeys } from "../../api-tokens/queries";
import { createApiToken, revokeApiToken, type ApiTokenRow } from "../../api-tokens/transport";
import { memberKeys } from "../../members/queries";
import { memberPresets, presetLabels, type MemberPreset } from "../../members/transport";
import { scimQuery } from "../../scim/queries";
import { mapGroup, type Group, type SyncEvent } from "../../scim/transport";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { PersonFact } from "../../ui/Person";
import { EmptyState } from "../../ui/states/EmptyState";
import { createRequestId } from "../../shared/requestId";
import { withRequestTimeout } from "../../shared/timeouts";
import { DateField, toDateValue } from "../../ui/DateField";
import { DateText } from "../../ui/DateText";
import { ContentStack, InlineFacts, Page, PageFailure, SettingRow, SettingRows, SettingsGroup } from "../../ui/layout";
import { OneTimeValueField } from "../../ui/OneTimeValueField";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";

const grants = ["contributor", "control_owner", "approver", "compliance_manager"] as const;

function Mapping({ access, group, close }: { access: WorkspaceAccess; group: Group; close: () => void }) {
  const client = useQueryClient();
  const [preset, setPreset] = useState<MemberPreset | null>(group.preset);
  const [requestId] = useState(() => createRequestId());
  const save = useMutation({
    mutationFn: () => mapGroup(access, group.id, preset, requestId),
    onSuccess: (settings) => {
      client.setQueryData(scimQuery(access).queryKey, settings);
      void client.invalidateQueries({ queryKey: memberKeys.page(access, "", null), exact: true });
      close();
    },
  });
  return (
    <FormDialog title="Group access" subtitle={group.displayName} submitLabel="Save mapping"
      isSubmitting={save.isPending} isDirty={preset !== group.preset} isSubmitDisabled={preset === group.preset}
      error={save.isError ? "Could not update access. Refresh the group list and try again." : undefined}
      onClose={() => { if (!save.isPending) close(); }} onSubmit={() => save.mutate()}>
      <RadioList label="Workspace permissions" value={preset ?? "none"} isDisabled={save.isPending}
        onChange={value => setPreset(grants.find(item => item === value) ?? null)}>
        <RadioListItem value="none" label="No additional access" description="This group grants no permissions." />
        {grants.map(item => <RadioListItem key={item} value={item} label={memberPresets[item].label}
          description={memberPresets[item].description} />)}
      </RadioList>
      <Text color="secondary">Applies to current and future members of this group. A change in access signs affected members out.</Text>
    </FormDialog>
  );
}

function Change({ event, memberId }: { event: SyncEvent; memberId: string }) {
  const fallback = event.person ? "Participant" : "No additional access";
  return (
    <InlineFacts>
      {event.person && <PersonFact person={event.person} />}
      {event.groupName && <bdi>{event.groupName}</bdi>}
      {event.previousPresets && event.presets && <>
        {presetLabels(event.previousPresets) || fallback} → {presetLabels(event.presets) || fallback}
      </>}
      {event.token ? <>Token <bdi>{event.token}</bdi></> : event.actor.id === memberId
        ? "Changed by you" : <>Changed by <PersonFact person={event.actor} /></>}
    </InlineFacts>
  );
}

type Dialog = { kind: "mapping"; group: Group } | { kind: "create" } | { kind: "revoke"; token: ApiTokenRow }
  | { kind: "secret"; token: ApiTokenRow; value: string };

function Provisioning({ access }: { access: WorkspaceAccess }) {
  const client = useQueryClient();
  const query = scimQuery(access);
  const settings = useQuery(query);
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
      void client.invalidateQueries({ queryKey: query.queryKey, exact: true });
      void client.invalidateQueries({ queryKey: apiTokenKeys.page(access, null), exact: true });
    },
    onError: () => setProblem("Could not save the change. Refresh the token list before trying again."),
  });
  if (settings.isPending) return <WorkspacePending view="scim" />;
  if (settings.isError) return <Page type="settings"><PageFailure kind="load" title="Could not load provisioning"
    headingLevel={2} isRetrying={settings.isFetching} onRetry={() => void settings.refetch()} /></Page>;
  const { tokens, groups, events, expiry: range } = settings.data;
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
    {dialog?.kind === "mapping" && <Mapping access={access} group={dialog.group} close={close} />}
    {dialog?.kind === "create" && <FormDrawer isDirty={Boolean(name.trim()) || expiry !== range.defaultExpiresOn} title="Create SCIM token" submitLabel="Create token"
      isSubmitting={save.isPending} error={problem || undefined} onSubmit={submit} onClose={close}>
      <TextInput label="Token name" placeholder="Identity provider" value={name} hasAutoFocus
        isDisabled={save.isPending} onChange={value => setName(value ?? "")} />
      <DateField label="Expires on" value={expiry} min={toDateValue(range.earliestExpiresOn)}
        max={toDateValue(range.latestExpiresOn)} onChange={setExpiry} isDisabled={save.isPending}
        onEntryErrorChange={entry => setInvalidDate(entry !== null)} />
      <Text color="secondary">This token can provision users, deactivate them and sync group memberships. Only workspace administrators can map groups to permissions.</Text>
    </FormDrawer>}
    {dialog?.kind === "secret" && <ApiTokenValueDialog token={dialog.token} value={dialog.value} onClose={close} />}
    {dialog?.kind === "revoke" && <ConfirmDialog title={`Revoke ${dialog.token.name}?`}
      description="Provisioning with this token stops immediately. Existing users keep their access."
      error={problem || undefined} actionLabel="Revoke token" isBusy={save.isPending} onClose={close}
      onConfirm={() => save.mutate(dialog.token)} />}
  </>;
  return <Page type="settings" overlays={overlays}
    primaryAction={<Button label="Create token" variant="primary" onClick={create} />}>
    <ContentStack>
      <OneTimeValueField label="SCIM 2.0 base URL" value={url} copyLabel="Copy base URL"
        copiedAnnouncement="Base URL copied" copyFailedMessage="Select the URL and copy it manually." />
      <SettingsGroup title="Bearer tokens">
        {tokens.length ? <SettingRows aria-label="Bearer tokens">
          {tokens.map(token => <SettingRow key={token.id} label={<bdi>{token.name}</bdi>}
            description={<>Expires <DateText value={token.expiresAt} /> · {token.lastUsedAt
              ? <>Last used <DateText value={token.lastUsedAt} withTime /></> : "Not used yet"}</>}
            value={<MoreMenu alignment="end" label={`Actions for ${token.name}`}
              items={[{ label: "Revoke", variant: "destructive", onClick: () => {
                setProblem(""); setDialog({ kind: "revoke", token });
              } }]} />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">Create a token to connect your identity provider.</EmptyState>}
      </SettingsGroup>
      <SettingsGroup title="Group access" description="New users start as Participants. Mapped groups add permissions. Roles assigned manually take precedence.">
        {groups.length ? <SettingRows aria-label="Group access">
          {groups.map(group => <SettingRow key={group.id} label={<bdi>{group.displayName}</bdi>}
            description={group.preset ? memberPresets[group.preset].label : "No additional access"}
            value={<Button label={group.preset ? "Edit mapping" : "Map group"} variant="secondary"
              onClick={() => setDialog({ kind: "mapping", group })} />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">Sync groups from your identity provider to assign access.</EmptyState>}
      </SettingsGroup>
      <SettingsGroup title="Recent changes" actions={<Button label="Refresh" variant="secondary"
        isDisabled={settings.isFetching} onClick={() => void settings.refetch()} />}>
        {events.length ? <SettingRows aria-label="Provisioning activity">
          {events.map((event, i) => <SettingRow key={i} label={event.action} description={<Change event={event} memberId={access.memberId} />}
            value={<DateText value={event.at} withTime />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">No provisioning changes yet.</EmptyState>}
      </SettingsGroup>
    </ContentStack>
  </Page>;
}

export default function ScimScreen() {
  const { access, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  return access && !verifyingNavigation ? <Provisioning key={sessionKey} access={access} /> : <WorkspacePending view="scim" />;
}
