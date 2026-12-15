import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  isValidEmail,
  isValidWorkspaceSlug,
  type BitbucketConnectRequest,
  type BitbucketConnectionDetails,
} from "./transport";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/**
 * Connects or verifies a Bitbucket Cloud workspace using the scoped API token from the
 * server token file. Never accepts a raw token from the browser.
 */
export function ConnectWorkspaceDrawer({
  existing,
  busy,
  error,
  onConnect,
  onClose,
}: {
  existing: BitbucketConnectionDetails | null;
  busy: boolean;
  error: string;
  onConnect: (input: BitbucketConnectRequest) => void;
  onClose: () => void;
}) {
  const initialWorkspace = existing?.bbWorkspace ?? "";
  const initialEmail = existing?.accountEmail ?? "";
  const initialScheduleEnabled = existing?.scheduleEnabled ?? false;
  const initialInterval = String(existing?.intervalHours ?? DEFAULT_INTERVAL_HOURS);

  const [bbWorkspace, setBbWorkspace] = useState(initialWorkspace);
  const [accountEmail, setAccountEmail] = useState(initialEmail);
  const [scheduleEnabled, setScheduleEnabled] = useState(initialScheduleEnabled);
  const [intervalText, setIntervalText] = useState(initialInterval);
  const [touchedWorkspace, setTouchedWorkspace] = useState(false);
  const [touchedEmail, setTouchedEmail] = useState(false);
  const [touchedInterval, setTouchedInterval] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const trimmedWorkspace = bbWorkspace.trim();
  const trimmedEmail = accountEmail.trim();
  const parsedInterval = Number(intervalText.trim());
  const intervalValid = !scheduleEnabled || (/^[0-9]+$/.test(intervalText.trim()) && isInterval(parsedInterval));

  const workspaceError = trimmedWorkspace.length === 0
    ? "Enter the Bitbucket Cloud workspace slug or UUID."
    : !isValidWorkspaceSlug(trimmedWorkspace)
      ? "Use lowercase letters, digits, hyphens, underscores, or a workspace UUID."
      : undefined;

  const emailError = trimmedEmail.length > 0 && !isValidEmail(trimmedEmail)
    ? "Enter a valid Atlassian account email address."
    : undefined;

  const intervalError = !intervalValid ? INTERVAL_RULE : undefined;
  const hasValidationError = Boolean(workspaceError || emailError || intervalError);

  const dirty = trimmedWorkspace !== initialWorkspace.trim()
    || trimmedEmail !== initialEmail.trim()
    || scheduleEnabled !== initialScheduleEnabled
    || (scheduleEnabled && intervalText.trim() !== initialInterval.trim());

  const title = existing?.connected
    ? "Edit Bitbucket Cloud connection"
    : existing
      ? "Reconnect Bitbucket Cloud workspace"
      : "Connect Bitbucket Cloud workspace";

  const submitLabel = existing?.connected
    ? "Save connection"
    : existing
      ? "Reconnect workspace"
      : "Connect workspace";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || hasValidationError) return;
    const payload: BitbucketConnectRequest = {
      bbWorkspace: trimmedWorkspace,
      scheduleEnabled,
      ...(trimmedEmail ? { accountEmail: trimmedEmail } : {}),
      ...(scheduleEnabled ? { intervalHours: parsedInterval } : {}),
    };
    onConnect(payload);
  }

  return (
    <FormDrawer
      isOpen
      title={title}
      subtitle="Verifies your server credential and connects this Bitbucket Cloud workspace. Tokens are never entered in the browser."
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={dirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <TextInput
        label="Bitbucket workspace"
        description="Workspace slug (lowercase letters, digits, hyphens, or underscores) or workspace UUID."
        value={bbWorkspace}
        onChange={setBbWorkspace}
        onBlur={() => setTouchedWorkspace(true)}
        isDisabled={busy}
        status={(submitted || touchedWorkspace) && workspaceError ? { type: "error", message: workspaceError } : undefined}
      />
      <TextInput
        label="Atlassian account email"
        isOptional
        description="Email for Basic authentication with a scoped Atlassian API token."
        value={accountEmail}
        onChange={setAccountEmail}
        onBlur={() => setTouchedEmail(true)}
        isDisabled={busy}
        status={(submitted || touchedEmail) && emailError ? { type: "error", message: emailError } : undefined}
      />
      <CheckboxInput
        label="Enable scheduled collection"
        description="Automatically collect Bitbucket Cloud evidence on a fixed interval in UTC."
        value={scheduleEnabled}
        onChange={setScheduleEnabled}
        isDisabled={busy}
      />
      {scheduleEnabled && (
        <TextInput
          label="Interval (hours)"
          type="text"
          inputMode="numeric"
          description={INTERVAL_RULE}
          value={intervalText}
          onChange={setIntervalText}
          onBlur={() => setTouchedInterval(true)}
          isDisabled={busy}
          status={(submitted || touchedInterval) && intervalError ? { type: "error", message: intervalError } : undefined}
        />
      )}
    </FormDrawer>
  );
}
