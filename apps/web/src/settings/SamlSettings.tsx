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
import { deleteSaml, readSaml, samlKey, saveSaml, testSaml, type SamlSettings } from "./saml";

export function SamlRow({ access }: { access: WorkspaceAccess }) {
  const [edit, setEdit] = useState<SamlSettings | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const client = useQueryClient();
  const toast = useActionToast();
  const queryKey = samlKey(access);
  const query = useQuery({ queryKey, queryFn: ({ signal }) => readSaml(access, signal) });
  const test = useMutation({ mutationFn: () => testSaml(access) });
  function saved(settings: SamlSettings) {
    void client.cancelQueries({ queryKey, exact: true });
    client.setQueryData(queryKey, settings);
    setEdit(null);
    setDeleting(null);
  }
  const remove = useMutation({
    mutationFn: (revision: string) => deleteSaml(access, { revision }),
    onSuccess: (settings) => {
      saved(settings);
      toast.done("SAML connection deleted");
    },
  });
  const current = query.data?.connection;
  const description = !current ? "Connect your identity provider and require SSO for selected email domains."
    : !current.testedAt ? "Test your connection to enable SAML sign-in."
      : `${current.enforced ? "Required" : "Available"} for ${current.domains.join(", ")}`;
  return (
    <>
      <SettingRow label="SAML single sign-on" description={description} value={
        query.isPending ? <InlineTextSkeleton label="Loading SAML" />
          : query.isError ? <Button variant="secondary" label="Retry SAML" onClick={() => void query.refetch()} />
            : <InlineRow justify="end">
              <Button label={current ? "Manage SAML" : "Set up SAML"} variant="secondary" onClick={() => setEdit(query.data)} />
              {current && <MoreMenu label="SAML actions" alignment="end" items={withDestructiveLast([
                { id: "test", label: "Test connection", onClick: () => test.mutate() },
                { id: "delete", label: "Delete connection", variant: "destructive",
                  onClick: () => { remove.reset(); setDeleting(current.revision); } },
              ])} />}
            </InlineRow>
      } />
      {test.isError && <SettingRow label="Could not start the test" description="Check the identity provider settings and try again." />}
      {edit && <SamlDrawer settings={edit} access={access} close={() => setEdit(null)} saved={saved} />}
      {deleting && <ConfirmDialog title="Delete SAML connection?"
        description="This ends all SAML sessions, cancels pending sign-ins and removes domain enforcement. Members can use the server’s existing sign-in method."
        actionLabel="Delete connection" actionVariant="destructive" isBusy={remove.isPending}
        onClose={() => setDeleting(null)} onConfirm={() => remove.mutate(deleting)}
        error={remove.isError ? "Could not delete the connection. Reload settings and try again." : undefined} />}
    </>
  );
}

function SamlDrawer({ settings, access, close, saved }: {
  settings: SamlSettings; access: WorkspaceAccess; close: () => void; saved: (settings: SamlSettings) => void;
}) {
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
  const problem = step === 1
    ? upload && upload.size > 192 * 1024 ? "Choose an XML file under 192 KB."
      : metadataUrl && !metadataUrl.startsWith("https://") ? "Use an HTTPS metadata URL."
        : !c && !upload && !metadataUrl ? "Enter a metadata URL or choose an XML file." : undefined
    : !email.trim() || !name.trim() || email.trim() === name.trim() ? "Enter two distinct attribute names."
      : !domainList.length || domainList.some((d) => !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(d)) ? "Enter email domains such as example.com."
        : !settings.administrators.some((admin) => admin.memberId === recovery) ? "Choose an administrator."
          : enforced && !canEnforce ? "Switch to optional sign-in to save and test this connection." : undefined;
  const save = useMutation({
    mutationFn: async () => saveSaml(access, {
      revision: c?.revision, metadataUrl: metadataUrl || undefined, metadataXml: await upload?.text(),
      emailAttribute: email.trim(), nameAttribute: name.trim(), domains: domainList, recoveryMember: recovery, enforced, allowIdpInitiated,
    }),
    onSuccess: (result) => { toast.done(enforced ? "SAML required for selected domains" : "SAML connection saved"); saved(result); },
  });

  return (
    <FormDrawer size="wide" title={step === 1 ? "SAML connection" : "Identity and access"} stepKey={String(step)}
      submitLabel={step === 1 ? "Continue" : "Save settings"} onClose={close}
      onBack={step === 2 ? () => setStep(1) : undefined}
      isSubmitting={save.isPending} isDirty={changed || allowIdpInitiated !== !!c?.allowIdpInitiated || recovery !== (c?.recoveryMember ?? member) || enforced !== !!c?.enforced}
      disabledReason={problem} isSubmitDisabled={!!problem}
      error={save.isError ? "Could not save SAML. Check the metadata, domain names and administrator’s sign-in access, then try again." : undefined}
      onSubmit={() => { if (!problem) { if (step === 1) setStep(2); else save.mutate(); } }}
    >
      {step === 1 ? <>
        <SettingsGroup title="Service provider">
          <Facts placement="stack" items={[
            { label: "Entity ID", value: <Identifier isWhole label="entity ID" value={settings.entityId} /> },
            { label: "Assertion consumer service (ACS) URL", value: <Identifier isWhole label="ACS URL" value={settings.acsUrl} /> },
          ]} />
          <Text color="secondary">Use these values in your identity provider. Require signed assertions and the HTTP POST binding.</Text>
        </SettingsGroup>
        <SettingsGroup title="Identity provider" asForm>
          {c && <Facts placement="stack" items={[{ label: "Current issuer", value: <Identifier isWhole label="issuer" value={c.issuer} /> }]} />}
          <RadioList label="Metadata source" value={source} onChange={(value) => setSource(value ?? "url")}>
            <RadioListItem value="url" label="Metadata URL" />
            <RadioListItem value="file" label="Upload XML" />
          </RadioList>
          {source === "url"
            ? <TextInput label={c ? "Replacement metadata URL" : "Metadata URL"} type="url" value={url} onChange={setUrl}
                placeholder="https://idp.example.com/metadata" isOptional={!!c} description="Imported once when you save." />
            : <FileInput label="Metadata XML" accept=".xml,application/xml,text/xml" value={file}
                description="One identity provider, up to 192 KB." onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)} />}
        </SettingsGroup>
      </> : <>
        <SettingsGroup title="Attribute mapping" asForm>
          <FormLayout defaultOptionality="required" direction={narrow ? "vertical" : "horizontal"}>
            <TextInput label="Email attribute" value={email} onChange={setEmail} isRequired />
            <TextInput label="Name attribute" value={name} onChange={setName} isRequired />
          </FormLayout>
          <Text color="secondary">The email must match one active workspace member. Sign-in never creates a new account.</Text>
        </SettingsGroup>
        <SettingsGroup title="Sign-in policy">
          <FormLayout defaultOptionality="required">
            <TextInput label="Email domains" placeholder="example.com, example.org" value={domains} onChange={setDomains}
              description="Separate exact domains with commas." isRequired />
            <Selector label="Break-glass administrator" value={recovery} isRequired
              options={settings.administrators.map((a) => ({ value: a.memberId, label: a.displayName ?? "Unnamed administrator" }))}
              onChange={(value) => setRecovery(value ?? "")} />
            <Text color="secondary">When this administrator bypasses required SAML, the activity log records it and other administrators receive an inbox alert.</Text>
            <CheckboxInput label="Allow sign-in from the identity provider" value={allowIdpInitiated} onChange={setAllowIdpInitiated}
              description="Members can launch this workspace from their provider and confirm their account here." />
            <RadioList label="SAML sign-in" value={enforced ? "required" : "optional"} onChange={(value) => setEnforced(value === "required")}>
              <RadioListItem value="optional" label="Optional" />
              <RadioListItem value="required" label="Required" isDisabled={!canEnforce} />
            </RadioList>
            {!canEnforce && <Text color="secondary">Save, then test with your own account before requiring SAML.</Text>}
            {enforced && <Notice status="warning" title="Members on these domains must use SAML. Members without a contact email cannot sign in unless designated for recovery." />}
          </FormLayout>
        </SettingsGroup>
      </>}
    </FormDrawer>
  );
}
