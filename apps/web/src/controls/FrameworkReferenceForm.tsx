import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { checkFrameworkCitation, frameworkLabels, type FrameworkCitation, type FrameworkCitationField } from "./frameworkReferenceTransport";

const frameworks = Object.entries(frameworkLabels).map(([value, label]) => ({ value, label }));

export default function FrameworkReferenceForm({
  controlTitle, busy, error, onSave, onCancel,
}: {
  controlTitle: string;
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
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!problem) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [problem]);

  function submit() {
    if (busy) return;
    const citation = checkFrameworkCitation(framework, edition, referenceCode);
    setProblem("error" in citation ? citation.error : null);
    if ("value" in citation) {
      serverError.submitted();
      onSave(citation.value);
    }
  }

  const isDirty = Boolean(framework || edition || referenceCode);
  const missing = !framework
    ? "Choose a framework."
    : !edition.trim()
      ? "Enter an edition."
      : !referenceCode.trim()
        ? "Enter a reference code."
        : undefined;
  return (
    <FormDrawer
      title="Add external reference"
      subtitle={controlTitle}
      formRef={formRef}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel="Save external reference"
      isSubmitting={busy}
      disabledReason={missing}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
    >
      <Selector
        label="Framework"
        options={frameworks}
        value={framework}
        onChange={setFramework}
        placeholder="Select a framework"
        isRequired
        isDisabled={busy}
        status={fieldStatus(problem, "framework")}
      />
      <TextInput
        label="Edition"
        placeholder="e.g. 2.0"
        value={edition}
        onChange={setEdition}
        isRequired
        isDisabled={busy}
        autoCapitalize="none"
        status={fieldStatus(problem, "edition")}
      />
      <TextInput
        label="Reference code"
        placeholder="e.g. PR.AA-01"
        value={referenceCode}
        onChange={setReferenceCode}
        isRequired
        isDisabled={busy}
        autoCapitalize="none"
        status={fieldStatus(problem, "referenceCode")}
      />
    </FormDrawer>
  );
}
