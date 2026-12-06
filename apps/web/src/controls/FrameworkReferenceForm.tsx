import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { checkFrameworkCitation, frameworkLabels, type FrameworkCitation, type FrameworkCitationField } from "./frameworkReferenceTransport";
import { useControlSubsectionLevel } from "./outline";

const frameworks = Object.entries(frameworkLabels).map(([value, label]) => ({ value, label }));

export default function FrameworkReferenceForm({
  revision, busy, error, onSave, onCancel,
}: {
  revision: number;
  busy: boolean;
  error: string;
  onSave: (citation: FrameworkCitation) => void;
  onCancel: () => void;
}) {
  const [framework, setFramework] = useState<string>();
  const [edition, setEdition] = useState("");
  const [referenceCode, setReferenceCode] = useState("");
  const [problem, setProblem] = useState<FieldProblem<FrameworkCitationField> | null>(null);
  const serverError = useServerError(error, problem);
  const heading = useRef<HTMLHeadingElement>(null);
  const level = useControlSubsectionLevel();

  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const citation = checkFrameworkCitation(framework, edition, referenceCode);
    setProblem("error" in citation ? citation.error : null);
    if ("value" in citation) {
      serverError.submitted();
      onSave(citation.value);
    }
  }

  return (
    <VStack as="section" aria-labelledby="add-framework-reference-heading" gap={3}>
      <Heading level={level} id="add-framework-reference-heading" ref={heading} tabIndex={-1}>Add framework reference</Heading>
      <form noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={4} maxWidth="42rem">
          <Text as="p" color="secondary">Control revision {revision}</Text>
          <Selector label="Framework" options={frameworks} value={framework} onChange={setFramework}
            placeholder="Select a framework" width="100%" isRequired isDisabled={busy} status={fieldStatus(problem, "framework")} />
          <TextInput label="Edition" value={edition} onChange={setEdition} isRequired isDisabled={busy} autoCapitalize="none"
            status={fieldStatus(problem, "edition")} />
          <TextInput label="Reference code" value={referenceCode} onChange={setReferenceCode} isRequired isDisabled={busy} autoCapitalize="none"
            status={fieldStatus(problem, "referenceCode")} />
          {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save framework reference" variant="primary" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
