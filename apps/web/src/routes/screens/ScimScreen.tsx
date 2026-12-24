import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import trTR from "@astryxdesign/core/locales/tr-TR.generated.js";
import type { WorkspaceAccess } from "../../api";
import ApiTokenValueDialog from "../../api-tokens/ApiTokenValueDialog";
import { apiTokenKeys } from "../../api-tokens/queries";
import { createApiToken, revokeApiToken, type ApiTokenRow } from "../../api-tokens/transport";
import { memberKeys } from "../../members/queries";
import type { MemberPreset } from "../../members/transport";
import { scimQuery } from "../../scim/queries";
import { mapGroup, type Group, type SyncEvent } from "../../scim/transport";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { PersonFact } from "../../ui/Person";
import { EmptyState } from "../../ui/states/EmptyState";
import { apiErrorCode } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { withRequestTimeout } from "../../shared/timeouts";
import { DateField, toDateValue } from "../../ui/DateField";
import { DateText } from "../../ui/DateText";
import { ContentStack, InlineFacts, Page, PageFailure, SettingRow, SettingRows, SettingsGroup } from "../../ui/layout";
import { OneTimeValueField } from "../../ui/OneTimeValueField";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { canManageSignIn } from "../../workspace-session/capabilities";
import { useWorkspaceRoute } from "../workspaceRouteContext";

const grants = ["contributor", "control_owner", "approver", "compliance_manager"] as const;

function Mapping({ access, group, givable, close }: { access: WorkspaceAccess; group: Group; givable: readonly MemberPreset[]; close: () => void }) {
  const { t } = useTranslation("scim");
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
    <FormDialog cancelLabel={t("cancel")} title={t("groupAccess")} subtitle={group.displayName} submitLabel={t("save")}
      isSubmitting={save.isPending} isDirty={preset !== group.preset} isSubmitDisabled={preset === group.preset}
      error={save.isError ? t(apiErrorCode(save.error) === "permissions_not_held" ? "mapRefused" : "mapError") : undefined}
      onClose={() => { if (!save.isPending) close(); }} onSubmit={() => save.mutate()}>
      <RadioList label={t("permissions")} value={preset ?? "none"} isDisabled={save.isPending}
        onChange={value => setPreset(grants.find(item => item === value) ?? null)}>
        <RadioListItem value="none" label={t("none")} description={t("noneHint")} />
        {grants.filter(item => givable.includes(item)).map(item => <RadioListItem key={item} value={item} label={t(`presets.${item}.label`)}
          description={t(`presets.${item}.description`)} />)}
      </RadioList>
      <Text color="secondary">{t("applies")}</Text>
    </FormDialog>
  );
}

function Change({ event, memberId }: { event: SyncEvent; memberId: string }) {
  const { t } = useTranslation("scim");
  const presetLabels = (presets: MemberPreset[]) => presets.map(key => t(`presets.${key}.label`)).join(", ");
  const fallback = event.person ? t("participant") : t("none");
  return (
    <InlineFacts>
      {event.person && <PersonFact person={event.person} />}
      {event.groupName && <bdi>{event.groupName}</bdi>}
      {event.previousPresets && event.presets && <>
        {presetLabels(event.previousPresets) || fallback} → {presetLabels(event.presets) || fallback}
      </>}
      {event.token ? <Trans ns="scim" i18nKey="token" components={{ name: <bdi>{event.token}</bdi> }} /> : event.actor.id === memberId
        ? t("byYou") : <Trans ns="scim" i18nKey="by" components={{ actor: <PersonFact person={event.actor} /> }} />}
    </InlineFacts>
  );
}

type Dialog = { kind: "mapping"; group: Group } | { kind: "create" } | { kind: "revoke"; token: ApiTokenRow }
  | { kind: "secret"; token: ApiTokenRow; value: string };

function Provisioning({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("scim");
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
    onError: () => setProblem(t("saveError")),
  });
  if (settings.isPending) return <WorkspacePending view="scim" />;
  if (settings.isError) return <Page type="settings"><PageFailure kind="load" title={t("loadError")}
    headingLevel={2} isRetrying={settings.isFetching} onRetry={() => void settings.refetch()} /></Page>;
  const { tokens, groups, events, expiry: range, givablePresets } = settings.data;
  const url = new URL("/api/v1/scim/v2/" + encodeURIComponent(access.workspaceId), window.location.origin).href;
  const mayCreate = canManageSignIn(access);
  function create() {
    setName("");
    setProblem("");
    setInvalidDate(false);
    setExpiry(toDateValue(range.defaultExpiresOn));
    setDialog({ kind: "create" });
  }
  function submit() {
    if (!name.trim()) return setProblem(t("nameRequired"));
    if (invalidDate || !expiry || expiry < range.earliestExpiresOn || expiry > range.latestExpiresOn) {
      return setProblem(t("dateRequired"));
    }
    save.mutate("create");
  }
  const close = () => { if (!save.isPending) setDialog(undefined); };
  const overlays = <>
    {dialog?.kind === "mapping" && <Mapping access={access} group={dialog.group} givable={givablePresets} close={close} />}
    {dialog?.kind === "create" && <FormDrawer cancelLabel={t("cancel")} isDirty={Boolean(name.trim()) || expiry !== range.defaultExpiresOn} title={t("createTitle")} submitLabel={t("create")}
      isSubmitting={save.isPending} error={problem || undefined} onSubmit={submit} onClose={close}>
      <TextInput label={t("name")} placeholder={t("provider")} value={name} hasAutoFocus
        isDisabled={save.isPending} onChange={value => setName(value ?? "")} />
      <DateField label={t("expiry")} value={expiry} min={toDateValue(range.earliestExpiresOn)}
        max={toDateValue(range.latestExpiresOn)} onChange={setExpiry} isDisabled={save.isPending}
        onEntryErrorChange={entry => setInvalidDate(entry !== null)} />
      <Text color="secondary">{t("tokenHint")}</Text>
    </FormDrawer>}
    {dialog?.kind === "secret" && <ApiTokenValueDialog token={dialog.token} value={dialog.value} onClose={close} />}
    {dialog?.kind === "revoke" && <ConfirmDialog cancelLabel={t("cancel")} title={t("revokeTitle", { name: dialog.token.name })}
      description={t("revokeHint")}
      error={problem || undefined} actionLabel={t("revokeToken")} isBusy={save.isPending} onClose={close}
      onConfirm={() => save.mutate(dialog.token)} />}
  </>;
  return <Page type="settings" overlays={overlays}
    primaryAction={mayCreate && <Button data-create-action="true" label={t("create")} variant="primary" onClick={create} />}>
    <ContentStack>
      <OneTimeValueField label={t("url")} value={url} copyLabel={t("copy")}
        copiedAnnouncement={t("copied")} copyFailedMessage={t("copyFailed")} />
      <SettingsGroup title={t("tokens")} isDescriptionShown
        description={mayCreate || !tokens.length ? undefined : t("administratorsOnly")}>
        {tokens.length ? <SettingRows aria-label={t("tokens")}>
          {tokens.map(token => <SettingRow key={token.id} label={<bdi>{token.name}</bdi>}
            description={<>{t("expires")} <DateText value={token.expiresAt} /> · {token.lastUsedAt
              ? <>{t("lastUsed")} <DateText value={token.lastUsedAt} withTime /></> : t("unused")}
              {token.replaceAdvised && <Text type="supporting" display="block" color="secondary">{t("replaceAdvised")}</Text>}</>}
            value={<MoreMenu alignment="end" label={t("actions", { name: token.name })}
              items={[{ label: t("revoke"), variant: "destructive", onClick: () => {
                setProblem(""); setDialog({ kind: "revoke", token });
              } }]} />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">{t(mayCreate ? "emptyTokens" : "administratorsOnly")}</EmptyState>}
      </SettingsGroup>
      <SettingsGroup title={t("groupAccess")} description={t("groupHint")}>
        {groups.length ? <SettingRows aria-label={t("groupAccess")}>
          {groups.map(group => <SettingRow key={group.id} label={<bdi>{group.displayName}</bdi>}
            description={group.preset ? t(`presets.${group.preset}.label`) : t("none")}
            value={(group.preset === null || givablePresets.includes(group.preset)) && <Button label={group.preset ? t("edit") : t("map")} variant="secondary"
              onClick={() => setDialog({ kind: "mapping", group })} />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">{t("emptyGroups")}</EmptyState>}
      </SettingsGroup>
      <SettingsGroup title={t("recent")} actions={<Button label={t("refresh")} variant="secondary"
        isDisabled={settings.isFetching} onClick={() => void settings.refetch()} />}>
        {events.length ? <SettingRows aria-label={t("activity")}>
          {events.map((event, i) => <SettingRow key={i} label={t(`events.${event.action}`, { defaultValue: event.action })} description={<Change event={event} memberId={access.memberId} />}
            value={<DateText value={event.at} withTime />} />)}
        </SettingRows> : <EmptyState variant="first-use" placement="region">{t("emptyEvents")}</EmptyState>}
      </SettingsGroup>
    </ContentStack>
  </Page>;
}

export default function ScimScreen() {
  const { i18n } = useTranslation("scim");
  const { access, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  return (
    <InternationalizationProvider locale={i18n.language === "tr" ? "tr-TR" : "en"} messages={{ "tr-TR": trTR }}>
      {access && !verifyingNavigation ? <Provisioning key={sessionKey} access={access} /> : <WorkspacePending view="scim" />}
    </InternationalizationProvider>
  );
}
