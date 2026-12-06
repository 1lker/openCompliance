import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { API_TOKEN_NAME_MAX_CHARS, apiTokenScopes, type ApiTokenScope, type ExpiryChoice, type NewApiToken } from "./transport";

type Field = "name" | "scopes" | "expiresOn";

const scopeKeys = Object.keys(apiTokenScopes) as ApiTokenScope[];

function nameProblem(name: string): FieldProblem<Field> | null {
  const trimmed = name.trim();
  return !trimmed || [...trimmed].length > API_TOKEN_NAME_MAX_CHARS || /\p{Cc}/u.test(trimmed)
    ? { field: "name", message: `Enter a name of up to ${API_TOKEN_NAME_MAX_CHARS} characters.` }
    : null;
}

function expiryRange(expiry: ExpiryChoice): FieldProblem<Field> {
  return {
    field: "expiresOn",
    message: `Choose a date from ${formatDate(expiry.earliestExpiresOn)} to ${formatDate(expiry.latestExpiresOn)}.`,
  };
}

/** `rejected`: the field holds typed text it refused, so the date behind it is not the one shown. */
function expiryProblem(expiresOn: string | undefined, rejected: boolean, expiry: ExpiryChoice): FieldProblem<Field> | null {
  return rejected || !expiresOn || expiresOn < expiry.earliestExpiresOn || expiresOn > expiry.latestExpiresOn
    ? expiryRange(expiry)
    : null;
}

/** DESIGN.md pattern 2: the form that creates an API token. Its value is shown once, after it is created. */
export default function CreateApiTokenDrawer({ expiry, busy, error, onClose, onSubmit }: {
  expiry: ExpiryChoice;
  busy: boolean;
  /** The answer to the last submit: under the expiry field when it belongs there, else at the top. */
  error: { message: string; field?: "expiresOn" } | undefined;
  onClose: () => void;
  onSubmit: (input: NewApiToken) => void;
}) {
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenScope[]>(["read_status"]);
  const [expiresOn, setExpiresOn] = useState<ISODateString | undefined>(expiry.defaultExpiresOn as ISODateString);
  // Text the date field holds and rejects never reaches onChange: the date above is then not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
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

  function submit() {
    if (busy) return;
    const next = nameProblem(name)
      ?? (scopes.length ? null : { field: "scopes" as const, message: "Choose at least one scope." })
      ?? expiryProblem(expiresOn, dateRejected, expiry);
    setProblem(next);
    if (next || !expiresOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSubmit({ name: name.trim(), scopes, expiresOn });
  }

  return (
    <FormDrawer title="Create API token" subtitle="Its value is shown once, when it is created"
      onClose={onClose} onSubmit={submit} submitLabel="Create API token" isSubmitting={busy}
      isDirty={Boolean(name.trim()) || scopes.length !== 1 || expiresOn !== expiry.defaultExpiresOn || dateRejected}
      error={serverError.shown || undefined} onFormChange={serverError.edited} formRef={form}>
      <TextInput label="Name" value={name} isDisabled={busy} width="100%" hasAutoFocus
        description="The script or tool that uses it. Activity records what the token does under this name."
        onChange={(value) => { setName(value); if (problem?.field === "name") setProblem(null); }}
        onBlur={() => { if (name.trim()) setProblem((current) => current ?? nameProblem(name)); }}
        status={fieldStatus(shown, "name")} />
      <CheckboxList label="Scopes" description="What the token may do. It opens no other route and no screen of this app."
        value={scopes} isDisabled={busy} status={fieldStatus(shown, "scopes")}
        onChange={(next) => { setScopes(scopeKeys.filter((scope) => next.includes(scope))); setProblem(null); }}>
        {scopeKeys.map((scope) => (
          // A node, not a string: the list item cuts a string description to one line.
          <CheckboxListItem key={scope} value={scope} label={apiTokenScopes[scope].label}
            description={<>{apiTokenScopes[scope].description}</>} />
        ))}
      </CheckboxList>
      <DateField label="Expires on (UTC)" value={expiresOn} isDisabled={busy}
        min={expiry.earliestExpiresOn as ISODateString} max={expiry.latestExpiresOn as ISODateString}
        description={`The token stops working at the start of this day. ${formatDate(expiry.latestExpiresOn)} at the latest.`}
        onChange={(value) => { setExpiresOn(value); setFieldError(null); if (problem?.field === "expiresOn") setProblem(null); }}
        onEntryErrorChange={(entry) => {
          setDateRejected(entry !== null);
          if (entry === null && problem?.field === "expiresOn") setProblem(null);
        }}
        status={fieldStatus(shown, "expiresOn") ?? (dateRejected ? fieldStatus(expiryRange(expiry), "expiresOn") : undefined)} />
    </FormDrawer>
  );
}
