import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { CUSTOM_RULE_ID_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CADENCE_MAX_HOURS, isRuleId, type NewCustomRule } from "./transport";

type Field = "id" | "title" | "description" | "passesWhen" | "failsWhen" | "cadenceHours";

function textProblem(field: Field, value: string, max: number, message: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  return !trimmed || codePointLength(trimmed) > max ? { field, message } : null;
}

/** `rejected`: the field holds typed text it refused, so the hours behind it are not the ones shown. */
function cadenceProblem(hours: number | undefined, rejected: boolean): FieldProblem<Field> | null {
  return !rejected && hours !== undefined && Number.isSafeInteger(hours) && hours > 0 && hours <= CADENCE_MAX_HOURS
    ? null
    : { field: "cadenceHours", message: `Enter a whole number of hours from 1 to ${CADENCE_MAX_HOURS}.` };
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
  // Text the hours field holds and rejects never reaches onChange: the hours above are then not what the field shows.
  const [cadenceRejected, setCadenceRejected] = useState(false);
  // The field commits its text and reports a rejection as it loses focus, before the state above updates.
  const committedCadence = useRef<{ hours: number | undefined; rejected: boolean }>({ hours: undefined, rejected: false });
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const [fieldError, setFieldError] = useState<FieldProblem<Field> | null>(null);
  // Each refusal is a new object, so a second refusal like the first shows again and moves focus to its field.
  useEffect(() => {
    setFieldError(error?.field ? { field: error.field, message: error.message } : null);
    if (error?.field) setFocusInvalid((count) => count + 1);
  }, [error]);
  const serverError = useServerError(error && !error.field ? error.message : "", problem);
  const shown = problem ?? fieldError;
  const clear = (field: Field) => {
    if (problem?.field === field) setProblem(null);
    if (fieldError?.field === field) setFieldError(null);
  };

  const checks: Record<Field, () => FieldProblem<Field> | null> = {
    id: () => isRuleId(id.trim()) ? null : {
      field: "id",
      message: `Use lowercase letters and digits, in words joined by dots or hyphens, up to ${CUSTOM_RULE_ID_MAX} characters.`,
    },
    title: () => textProblem("title", title, TITLE_MAX, `Enter a title of up to ${TITLE_MAX} characters.`),
    description: () => textProblem("description", description, TEXT_MAX, `Say what the rule checks, in up to ${TEXT_MAX} characters.`),
    passesWhen: () => textProblem("passesWhen", passesWhen, TEXT_MAX, `Say when it passes, in up to ${TEXT_MAX} characters.`),
    failsWhen: () => textProblem("failsWhen", failsWhen, TEXT_MAX, `Say when it fails, in up to ${TEXT_MAX} characters.`),
    cadenceHours: () => cadenceProblem(cadenceHours, cadenceRejected),
  };
  /** DESIGN.md 1.6: a field that holds input is checked when it loses focus; an empty one waits for submit. */
  const blur = (field: Field, filled: boolean) => {
    if (filled) setProblem((current) => current ?? checks[field]());
  };

  function submit() {
    if (busy) return;
    const next = checks.id() ?? checks.title() ?? checks.description() ?? checks.passesWhen() ?? checks.failsWhen()
      ?? checks.cadenceHours();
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
    <FormDrawer title="Define custom rule" subtitle="A script reports its results through an API token" size="wide"
      onClose={onClose} onSubmit={submit} submitLabel="Define rule" isSubmitting={busy}
      isDirty={Boolean(id || title || description || passesWhen || failsWhen || cadenceHours !== undefined || cadenceRejected)}
      error={serverError.shown || undefined} onFormChange={serverError.edited} formRef={form}>
      <TextInput label="Identifier" value={id} isDisabled={busy} hasAutoFocus
        description="The name a script sends results to, such as backups.restore-tested. It cannot change later."
        onChange={(value) => { setId(value); clear("id"); }} onBlur={() => blur("id", Boolean(id.trim()))}
        status={fieldStatus(shown, "id")} />
      <TextInput label="Title" value={title} isDisabled={busy}
        onChange={(value) => { setTitle(value); clear("title"); }} onBlur={() => blur("title", Boolean(title.trim()))}
        status={fieldStatus(shown, "title")} />
      <TextArea label="What it checks" value={description} isDisabled={busy}
        onChange={(value) => { setDescription(value); clear("description"); }}
        onBlur={() => blur("description", Boolean(description.trim()))} status={fieldStatus(shown, "description")} />
      <TextArea label="Passes when" value={passesWhen} isDisabled={busy}
        onChange={(value) => { setPassesWhen(value); clear("passesWhen"); }}
        onBlur={() => blur("passesWhen", Boolean(passesWhen.trim()))} status={fieldStatus(shown, "passesWhen")} />
      <TextArea label="Fails when" value={failsWhen} isDisabled={busy}
        onChange={(value) => { setFailsWhen(value); clear("failsWhen"); }}
        onBlur={() => blur("failsWhen", Boolean(failsWhen.trim()))} status={fieldStatus(shown, "failsWhen")} />
      <NumberInput label="Expected every" units="hours" value={cadenceHours} isDisabled={busy} min={1} isIntegerOnly
        description="With no result in this time, the rule shows as not reported."
        onChange={(value) => {
          committedCadence.current.hours = value ?? undefined;
          setCadenceHours(value ?? undefined);
          clear("cadenceHours");
        }}
        onEntryErrorChange={(entry) => {
          committedCadence.current.rejected = entry !== null;
          setCadenceRejected(entry !== null);
          if (entry === null) clear("cadenceHours");
        }}
        onBlur={() => {
          const { hours, rejected } = committedCadence.current;
          if (hours !== undefined || rejected) setProblem((current) => current ?? cadenceProblem(hours, rejected));
        }}
        status={fieldStatus(shown, "cadenceHours")} />
    </FormDrawer>
  );
}
