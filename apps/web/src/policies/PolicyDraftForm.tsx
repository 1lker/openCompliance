import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { normalizePolicyDraft, type PolicyDraft, type PolicyRevision } from "./transport";

export default function PolicyDraftForm({ initial, busy, error, onSave, onCancel }: {
  initial?: PolicyRevision;
  busy: boolean;
  error: string;
  onSave: (draft: PolicyDraft) => void;
  onCancel: () => void;
}) {
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const [title, setTitle] = useState(initial?.title ?? "");
  const [content, setContent] = useState(initial?.content ?? "");
  const [validation, setValidation] = useState("");
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const draft = normalizePolicyDraft(title, content);
    if (!draft) setValidation("Enter a title of up to 160 characters and policy text of up to 16,000 characters.");
    else {
      setValidation("");
      onSave(draft);
    }
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={3} id={headingId} ref={heading} tabIndex={-1}>{initial ? "New draft revision" : "New policy draft"}</Heading>
      {initial && <Text as="p" type="supporting">Based on revision {initial.revision}</Text>}
      <form noValidate onSubmit={submit}>
        <VStack gap={4} maxWidth="48rem">
          <TextInput label="Policy title" value={title} onChange={setTitle} isDisabled={busy} isRequired />
          <TextArea label="Policy text" value={content} onChange={setContent} rows={12} isDisabled={busy} isRequired />
          {(validation || error) && <Text as="p" role="alert">{validation || error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save draft" variant="primary" isLoading={busy} />
            <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
