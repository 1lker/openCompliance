import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { isRuleId, RULE_ID_MAX_CHARS, TEXT_MAX_CHARS, TITLE_MAX_CHARS, type NewCustomRule } from "./transport";

type Field = "id" | "title" | "description" | "passesWhen" | "failsWhen" | "cadenceHours";

function textProblem(field: Field, value: string, max: number, message: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  return !trimmed || [...trimmed].length > max ? { field, message } : null;
}

/** DESIGN.md pattern 2: the form that defines a custom rule a script reports results for. */
export default function DefineCustomRuleDrawer({ busy, error, onClose, onSubmit }: {
  busy: boolean;
  /** The answer to the last submit: under the identifier when it belongs there, else at the top. */
  error: { message: string; field?: "id" } | undefined;
  onClose: () => void;
  onSubmit: (input: NewCustomRule) => void;
}) {
  const [id, setId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [passesWhen, setPassesWhen] = useState("");
  const [failsWhen, setFailsWhen] = useState("");
  const [cadenceHours, setCadenceHours] = useState<number | undefined>();
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const [fieldError, setFieldError] = useState<FieldProblem<Field> | null>(null);
  useEffect(() => setFieldError(error?.field ? { field: error.field, message: error.message } : null), [error]);
  const serverError = useServerError(error && !error.field ? error.message : "", problem);
  const shown = problem ?? fieldError;
  const clear = (field: Field) => {
    if (problem?.field === field) setProblem(null);
    if (fieldError?.field === field) setFieldError(null);
  };

  function submit() {
    if (busy) return;
    const next = (isRuleId(id.trim()) ? null : {
      field: "id" as const,
      message: `Use lowercase letters and digits, in words joined by dots or hyphens, up to ${RULE_ID_MAX_CHARS} characters.`,
    })
      ?? textProblem("title", title, TITLE_MAX_CHARS, `Enter a title of up to ${TITLE_MAX_CHARS} characters.`)
      ?? textProblem("description", description, TEXT_MAX_CHARS, `Say what the rule checks, in up to ${TEXT_MAX_CHARS} characters.`)
      ?? textProblem("passesWhen", passesWhen, TEXT_MAX_CHARS, `Say when it passes, in up to ${TEXT_MAX_CHARS} characters.`)
      ?? textProblem("failsWhen", failsWhen, TEXT_MAX_CHARS, `Say when it fails, in up to ${TEXT_MAX_CHARS} characters.`)
      ?? (cadenceHours !== undefined && Number.isSafeInteger(cadenceHours) && cadenceHours > 0 && cadenceHours <= 2147483647
        ? null
        : { field: "cadenceHours" as const, message: "Enter how many hours may pass between results." });
    setProblem(next);
    if (next || cadenceHours === undefined) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSubmit({
      id: id.trim(),
      title: title.trim(),
      description: description.trim(),
      passesWhen: passesWhen.trim(),
      failsWhen: failsWhen.trim(),
      cadenceHours,
    });
  }

  return (
    <FormDrawer title="Define custom rule" subtitle="A script reports its results through an API token"
      onClose={onClose} onSubmit={submit} submitLabel="Define rule" isSubmitting={busy}
      isDirty={Boolean(id || title || description || passesWhen || failsWhen || cadenceHours !== undefined)}
      error={serverError.shown || undefined} onFormChange={serverError.edited} formRef={form}>
      <TextInput label="Identifier" value={id} isDisabled={busy} width="100%" hasAutoFocus
        description="The name a script sends results to, such as backups.restore-tested. It cannot change later."
        onChange={(value) => { setId(value); clear("id"); }} status={fieldStatus(shown, "id")} />
      <TextInput label="Title" value={title} isDisabled={busy} width="100%"
        onChange={(value) => { setTitle(value); clear("title"); }} status={fieldStatus(shown, "title")} />
      <TextArea label="What it checks" value={description} isDisabled={busy}
        onChange={(value) => { setDescription(value); clear("description"); }} status={fieldStatus(shown, "description")} />
      <TextArea label="Passes when" value={passesWhen} isDisabled={busy}
        onChange={(value) => { setPassesWhen(value); clear("passesWhen"); }} status={fieldStatus(shown, "passesWhen")} />
      <TextArea label="Fails when" value={failsWhen} isDisabled={busy}
        onChange={(value) => { setFailsWhen(value); clear("failsWhen"); }} status={fieldStatus(shown, "failsWhen")} />
      <NumberInput label="Expected every" units="hours" value={cadenceHours} isDisabled={busy} min={1} isIntegerOnly
        description="With no result in this time, the rule shows as not reported."
        onChange={(value) => { setCadenceHours(value ?? undefined); clear("cadenceHours"); }}
        status={fieldStatus(shown, "cadenceHours")} />
    </FormDrawer>
  );
}
