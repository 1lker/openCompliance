import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, FormRow, InlineRow, Notice, SettingRow, SettingsGroup } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { readSaml, saveSaml, startSaml, type SamlSettings } from "./saml";

export function SamlRow({ access }: { access: WorkspaceAccess }) {
  const [editing, setEditing] = useState(false);
  const query = useQuery({
    queryKey: ["workspace-saml", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readSaml(signal),
  });
  const test = useMutation({ mutationFn: () => startSaml() });
  const current = query.data?.connection;
  const description = !current ? "Connect your identity provider and require SSO for selected email domains."
    : [current.enforced ? "Required" : current.testedAt ? "Tested · Optional" : "Test required", current.domains.join(", ")].join(" · ");
  return (
    <>
      <SettingRow label="SAML single sign-on" description={description} value={
        query.isPending ? <InlineTextSkeleton label="Loading SAML" />
          : query.isError ? <Button variant="secondary" label="Retry SAML" onClick={() => void query.refetch()} />
            : <InlineRow justify="end">
              {current && <Button label="Test connection" variant="secondary" isDisabled={test.isPending} onClick={() => test.mutate()} />}
              <Button label={current ? "Manage SAML" : "Set up SAML"} variant="secondary" onClick={() => setEditing(true)} />
            </InlineRow>
      } />
      {test.isError && <SettingRow label="Could not start the test" description="Check the identity provider settings and try again." />}
      {editing && query.data && <SamlDrawer settings={query.data} member={access.memberId}
        close={() => setEditing(false)} saved={() => { setEditing(false); void query.refetch(); }} />}
    </>
  );
}

function SamlDrawer({ settings, member, close, saved }: {
  settings: SamlSettings; member: string; close: () => void; saved: () => void;
}) {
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
    mutationFn: async () => saveSaml({
      revision: c?.revision, metadataUrl: metadataUrl || undefined, metadataXml: await upload?.text(),
      emailAttribute: email.trim(), nameAttribute: name.trim(), domains: domainList, recoveryMember: recovery, enforced,
    }),
    onSuccess: () => { toast.done(enforced ? "SAML required for selected domains" : "SAML connection saved"); saved(); },
  });

  return (
    <FormDrawer title={step === 1 ? "SAML connection" : "Identity and access"} stepKey={String(step)}
      submitLabel={step === 1 ? "Continue" : "Save settings"} onClose={close}
      onBack={step === 2 ? () => setStep(1) : undefined}
      isSubmitting={save.isPending} isDirty={changed || recovery !== (c?.recoveryMember ?? member) || enforced !== !!c?.enforced}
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
          <SegmentedControl label="Metadata source" value={source} onChange={(value) => setSource(value ?? "url")}>
            <SegmentedControlItem value="url" label="Metadata URL" />
            <SegmentedControlItem value="file" label="Upload XML" />
          </SegmentedControl>
          {source === "url"
            ? <TextInput label={c ? "Replacement metadata URL" : "Metadata URL"} type="url" value={url} onChange={setUrl}
                placeholder="https://idp.example.com/metadata" isOptional={!!c} description="Imported once when you save." />
            : <FileInput label="Metadata XML" accept=".xml,application/xml,text/xml" value={file}
                description="One identity provider, up to 192 KB." onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)} />}
        </SettingsGroup>
      </> : <>
        <SettingsGroup title="Attribute mapping" asForm>
          <FormRow>
            <TextInput label="Email attribute" value={email} onChange={setEmail} isRequired />
            <TextInput label="Name attribute" value={name} onChange={setName} isRequired />
          </FormRow>
          <Text color="secondary">The email must match one active workspace member. Sign-in never creates a new account.</Text>
        </SettingsGroup>
        <SettingsGroup title="Sign-in policy" asForm>
          <TextInput label="Email domains" placeholder="example.com, example.org" value={domains} onChange={setDomains}
            description="Separate exact domains with commas." isRequired />
          <Selector label="Break-glass administrator" value={recovery} isRequired
            options={settings.administrators.map((a) => ({ value: a.memberId, label: a.displayName ?? "Unnamed administrator" }))}
            onChange={(value) => setRecovery(value ?? "")} />
          <Text color="secondary">This administrator can use the existing sign-in method. Each use is logged and alerts the other administrators.</Text>
          <SegmentedControl label="SAML sign-in" value={enforced ? "required" : "optional"} onChange={(value) => setEnforced(value === "required")}>
            <SegmentedControlItem value="optional" label="Optional" />
            <SegmentedControlItem value="required" label="Required" isDisabled={!canEnforce} />
          </SegmentedControl>
          {!canEnforce && <Text color="secondary">Save, then test with your own account before requiring SAML.</Text>}
          {enforced && <Notice status="warning" title="Members on these domains will need SAML to sign back in." />}
        </SettingsGroup>
      </>}
    </FormDrawer>
  );
}
