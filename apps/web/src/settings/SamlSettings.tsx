import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { FileInput } from "@astryxdesign/core/FileInput";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withDestructiveLast } from "../ui/layout/menuOrder";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { useActionToast } from "../ui/feedback";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, InlineRow, Notice, SettingRow, SettingsGroup } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { deleteSaml, readSaml, samlKey, saveSaml, samlTestReturn, testSaml, type SamlSettings } from "./saml";
import { canManageSignIn } from "../workspace-session/capabilities";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** An email domain in lower case, such as `mail.example.com`: labels with a dot between them. */
const DOMAIN_NAME = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;

export function SamlRow({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const [edit, setEdit] = useState<SamlSettings | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const client = useQueryClient();
  const toast = useActionToast();
  const queryKey = samlKey(access);
  const query = useQuery({ queryKey, queryFn: ({ signal }) => readSaml(access, signal) });
  const test = useMutation({ mutationFn: () => testSaml(access) });
  // The server sends a test that did not finish back here with its reason in the fragment.
  const [testReturn, setTestReturn] = useState(() => samlTestReturn(window.location.hash));
  function saved(settings: SamlSettings) {
    void client.cancelQueries({ queryKey, exact: true });
    client.setQueryData(queryKey, settings);
    setEdit(null);
    setDeleting(null);
    // The settings are new, so the last test says nothing about them, also after a reload.
    if (testReturn) {
      setTestReturn(undefined);
      window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}`);
    }
  }
  const remove = useMutation({
    mutationFn: (revision: string) => deleteSaml(access, { revision }),
    onSuccess: (settings) => {
      saved(settings);
      toast.done(t("saml.deleted"));
    },
  });
  const current = query.data?.connection;
  const description = query.isError && !query.data ? t("saml.loadFailed") : !current ? t("saml.connect")
    : !current.testedAt ? t("saml.testRequired")
      : t(current.enforced ? "saml.requiredFor" : "saml.availableFor", { domains: current.domains.join(", ") });
  return (
    <>
      <SettingRow label={t("saml.title")} description={description} value={
        query.isPending ? <InlineTextSkeleton label={t("saml.loading")} />
          : query.isError ? <Button variant="secondary" label={t("saml.retry")} onClick={() => void query.refetch()} />
            : canManageSignIn(access) && <InlineRow justify="end">
              <Button label={current ? t("saml.manage") : t("saml.setup")} variant="secondary" onClick={() => setEdit(query.data)} />
              {current && <MoreMenu label={t("saml.actions")} alignment="end" items={withDestructiveLast([
                { id: "test", label: t("saml.test"), onClick: () => test.mutate() },
                { id: "delete", label: t("saml.delete"), variant: "destructive",
                  onClick: () => { remove.reset(); setDeleting(current.revision); } },
              ])} />}
            </InlineRow>
      } />
      {test.isError && <SettingRow label={t("saml.testFailed")} description={t("saml.testRetry")} />}
      {testReturn && test.isIdle && (testReturn === "too_many_attempts"
        ? <SettingRow label={t("returns.too_many_attempts.title")} description={t("returns.too_many_attempts.description")} />
        : <SettingRow label={t("saml.testNotFinished")} description={t(testReturn === "server_busy" ? "saml.testServerBusyHint" : "saml.testNotFinishedHint")} />)}
      {edit && <SamlDrawer settings={edit} access={access} close={() => setEdit(null)} saved={saved} />}
      {deleting && <ConfirmDialog cancelLabel={t("saml.cancel")} title={t("saml.deleteTitle")}
        description={t("saml.deleteWarning")}
        actionLabel={t("saml.delete")} actionVariant="destructive" isBusy={remove.isPending}
        onClose={() => setDeleting(null)} onConfirm={() => remove.mutate(deleting)}
        error={remove.isError ? t("saml.deleteFailed") : undefined} />}
    </>
  );
}

function SamlDrawer({ settings, access, close, saved }: {
  settings: SamlSettings; access: WorkspaceAccess; close: () => void; saved: (settings: SamlSettings) => void;
}) {
  const { t } = useTranslation();
  const narrow = useIsNarrow();
  const member = access.memberId;
  const c = settings.connection;
  const toast = useActionToast();
  const [step, setStep] = useState(1);
  const [source, setSource] = useState("url");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [email, setEmail] = useState(c?.emailAttribute ?? "email");
  const [name, setName] = useState(c?.nameAttribute ?? "name");
  const [domains, setDomains] = useState(c?.domains.join(", ") ?? "");
  const [recovery, setRecovery] = useState(c?.recoveryMember ?? member);
  const [allowIdpInitiated, setAllowIdpInitiated] = useState(c?.allowIdpInitiated ?? false);
  const [enforced, setEnforced] = useState(c?.enforced ?? false);
  const domainList = domains.split(",").map((item) => item.trim().toLowerCase()).filter(Boolean);
  const upload = source === "file" ? file : null;
  const metadataUrl = source === "url" ? url.trim() : "";
  const changed = !!upload || !!metadataUrl || email !== (c?.emailAttribute ?? "email") || name !== (c?.nameAttribute ?? "name")
    || domains !== (c?.domains.join(", ") ?? "");
  const canEnforce = !!c?.testedAt && !changed;
  const save = useMutation({
    mutationFn: async () => saveSaml(access, {
      revision: c?.revision, metadataUrl: metadataUrl || undefined, metadataXml: await upload?.text(),
      emailAttribute: email.trim(), nameAttribute: name.trim(), domains: domainList, recoveryMember: recovery, enforced, allowIdpInitiated,
    }),
    onSuccess: (result) => { toast.done(enforced ? t("saml.enforcementSaved") : t("saml.saved")); saved(result); },
  });

  const { showMissing, missingStatus } = useMissingInput(step === 1
    ? (upload && upload.size > 192 * 1024 ? ["metadata", t("saml.fileTooLarge")]
      : metadataUrl && !metadataUrl.startsWith("https://") ? ["metadata", t("saml.httpsRequired")]
        : !c && !upload && !metadataUrl ? ["metadata", t("saml.metadataRequired")] : null)
    : !email.trim() ? ["email", t("saml.distinctAttributes")]
      : !name.trim() || email.trim() === name.trim() ? ["name", t("saml.distinctAttributes")]
        // Reviewed: the dots leave one way to split the text, so the time grows only with its length.
        : !domainList.length || domainList.some((d) => !DOMAIN_NAME.test(d)) ? ["domains", t("saml.invalidDomains")] // nosemgrep
          : !settings.administrators.some((admin) => admin.memberId === recovery) ? ["recovery", t("saml.chooseAdmin")]
            : enforced && !canEnforce ? ["enforced", t("saml.optionalFirst")] : null, step);
  return (
    <FormDrawer size="wide" cancelLabel={t("saml.cancel")} title={step === 1 ? t("saml.connection") : t("saml.identityAccess")} stepKey={String(step)}
      submitLabel={step === 1 ? t("saml.continue") : t("saml.save")} onClose={close}
      onBack={step === 2 ? () => setStep(1) : undefined}
      isSubmitting={save.isPending} isDirty={changed || allowIdpInitiated !== !!c?.allowIdpInitiated || recovery !== (c?.recoveryMember ?? member) || enforced !== !!c?.enforced}
      onMissing={showMissing}
      error={save.isError ? t("saml.saveFailed") : undefined}
      onSubmit={() => { if (step === 1) setStep(2); else save.mutate(); }}
    >
      {step === 1 ? <>
        <SettingsGroup title={t("saml.serviceProvider")}>
          <Facts placement="stack" items={[
            { label: t("saml.entityId"), value: <Identifier isWhole label={t("saml.copyEntity")} value={settings.entityId} /> },
            { label: t("saml.acs"), value: <Identifier isWhole label={t("saml.copyAcs")} value={settings.acsUrl} /> },
          ]} />
          <Text color="secondary">{t("saml.providerHint")}</Text>
        </SettingsGroup>
        <SettingsGroup title={t("saml.provider")} asForm>
          {c && <Facts placement="stack" items={[{ label: t("saml.issuer"), value: <Identifier isWhole label={t("saml.copyIssuer")} value={c.issuer} /> }]} />}
          <RadioList label={t("saml.source")} value={source} onChange={(value) => setSource(value ?? "url")}>
            <RadioListItem value="url" label={t("saml.url")} />
            <RadioListItem value="file" label={t("saml.upload")} />
          </RadioList>
          {source === "url"
            ? <TextInput label={c ? t("saml.replacement") : t("saml.url")} status={missingStatus("metadata")} type="url" value={url} onChange={setUrl}
                placeholder={t("saml.urlPlaceholder")} isOptional={!!c} labelTooltip={t("saml.importOnce")} />
            : <FileInput label={t("saml.xml")} status={missingStatus("metadata")} accept=".xml,application/xml,text/xml" value={file}
                labelTooltip={t("saml.xmlHint")} onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)} />}
        </SettingsGroup>
      </> : <>
        <SettingsGroup title={t("saml.mapping")} asForm>
          <FormLayout defaultOptionality="required" direction={narrow ? "vertical" : "horizontal"}>
            <TextInput label={t("saml.email")} status={missingStatus("email")} value={email} onChange={setEmail} isRequired />
            <TextInput label={t("saml.name")} status={missingStatus("name")} value={name} onChange={setName} isRequired />
          </FormLayout>
          <Text color="secondary">{t("saml.matching")}</Text>
        </SettingsGroup>
        <SettingsGroup title={t("saml.policy")}>
          <FormLayout defaultOptionality="required">
            <TextInput label={t("saml.domains")} status={missingStatus("domains")} placeholder={t("saml.domainsPlaceholder")} value={domains} onChange={setDomains}
              labelTooltip={t("saml.domainsHint")} isRequired />
            <Selector label={t("saml.recoveryAdmin")} status={missingStatus("recovery")} value={recovery} isRequired
              options={settings.administrators.map((a) => ({ value: a.memberId, label: a.displayName ?? t("saml.unnamed") }))}
              onChange={(value) => setRecovery(value ?? "")} />
            <Text color="secondary">{t("saml.recoveryHint")}</Text>
            <CheckboxInput label={t("saml.allowLaunch")} value={allowIdpInitiated} onChange={setAllowIdpInitiated}
              description={t("saml.launchHint")} />
            <RadioList label={t("saml.signIn")} status={missingStatus("enforced")} value={enforced ? "required" : "optional"} onChange={(value) => setEnforced(value === "required")}>
              <RadioListItem value="optional" label={t("saml.optional")} />
              <RadioListItem value="required" label={t("saml.required")} isDisabled={!canEnforce} />
            </RadioList>
            {!canEnforce && <Text color="secondary">{t("saml.testFirst")}</Text>}
            {enforced && <Notice status="warning" title={t("saml.enforcedWarning")} />}
          </FormLayout>
        </SettingsGroup>
      </>}
    </FormDrawer>
  );
}
