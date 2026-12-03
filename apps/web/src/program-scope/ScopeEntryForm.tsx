import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { normalizeScopeDefinition, scopeKinds, type ScopeDefinition, type ScopeRegisterEntry } from "./transport";

const scopeOptions = Object.entries(scopeKinds).map(([value, label]) => ({ value, label }));

/** Create or edit form in a Drawer. Editing records a new revision of the name and description. */
export default function ScopeEntryForm({ editing, busy, error, save, close }: {
  editing?: ScopeRegisterEntry;
  busy: boolean;
  error: string;
  save: (input: ScopeDefinition) => void;
  close: () => void;
}) {
  const [kind, setKind] = useState<string | undefined>(editing?.kind);
  const [name, setName] = useState(editing?.name ?? "");
  const [description, setDescription] = useState(editing?.description ?? "");
  const [submitted, setSubmitted] = useState(false);
  const input = normalizeScopeDefinition(kind, name, description);
  const title = editing ? `Edit ${editing.name}` : "Add scope entry";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!busy && input) save(input);
  }

  const missing = !kind ? "Choose a scope type." : !input ? "Enter a name and a description." : "";
  return (
    <Drawer isOpen onOpenChange={(open) => { if (!open && !busy) close(); }} label={title} purpose="form" width={480}>
      <form noValidate onSubmit={submit} className="scope-drawer-form">
        <Layout
          header={<DrawerHeader title={title} onOpenChange={(open) => { if (!open && !busy) close(); }} />}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                {editing && <Text type="supporting">Saves revision {editing.revision + 1}. Earlier revisions stay in the history.</Text>}
                <FormLayout defaultOptionality="required">
                  <Selector label="Scope type" options={scopeOptions} value={kind} onChange={setKind} isRequired
                    isDisabled={busy || editing !== undefined} width="100%"
                    description={editing ? "The type of a recorded entry does not change." : undefined}
                    status={submitted && !kind ? { type: "error", message: "Choose a scope type." } : undefined} />
                  <TextInput label="Name" value={name} onChange={setName} isRequired isDisabled={busy} data-autofocus
                    description="Up to 120 characters."
                    status={submitted && !input && name.trim() === "" ? { type: "error", message: "Enter a name." } : undefined} />
                  <TextArea label="Description" value={description} onChange={setDescription} isRequired isDisabled={busy}
                    description="Up to 1,000 characters."
                    status={submitted && !input && description.trim() === "" ? { type: "error", message: "Enter a description." } : undefined} />
                </FormLayout>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter>
              <HStack gap={2} wrap="wrap" vAlign="center">
                <Button type="submit" label={editing ? "Save revision" : "Save scope entry"} isDisabled={busy || !input} isLoading={busy} />
                <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                {missing && <Text type="supporting">{missing}</Text>}
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Drawer>
  );
}
