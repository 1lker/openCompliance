import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { normalizeScopeDefinition, scopeKinds, type ScopeDefinition } from "./transport";

const scopeOptions = Object.entries(scopeKinds).map(([value, label]) => ({ value, label }));

export default function ScopeEntryForm({ busy, error, save, cancel }: {
  busy: boolean; error: string; save: (input: ScopeDefinition) => void; cancel: () => void;
}) {
  const [kind, setKind] = useState<string>();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [validation, setValidation] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const input = normalizeScopeDefinition(kind, name, description);
    setValidation(input ? "" : "Choose a scope type and enter a name of up to 120 characters and a description of up to 1,000 characters.");
    if (input) save(input);
  }

  return (
    <VStack as="section" aria-labelledby="add-scope-entry-heading" gap={3}>
      <Heading id="add-scope-entry-heading" level={2} ref={heading} tabIndex={-1}>Add scope entry</Heading>
      <form noValidate onSubmit={submit}>
        <VStack gap={4} maxWidth="42rem">
          <Selector label="Scope type" options={scopeOptions} value={kind} onChange={setKind} isRequired isDisabled={busy} width="100%" />
          <TextInput label="Name" value={name} onChange={setName} isRequired isDisabled={busy} />
          <TextArea label="Description" value={description} onChange={setDescription} isRequired isDisabled={busy} />
          {(validation || error) && <Text as="p" role="alert">{validation || error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save scope entry" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
