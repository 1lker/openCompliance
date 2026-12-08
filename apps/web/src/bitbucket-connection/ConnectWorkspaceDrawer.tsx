import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { SettingCode } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  isValidEmail,
  isValidWorkspaceSlug,
  type BitbucketConnectRequest,
  type BitbucketConnectionDetails,
} from "./transport";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/**
 * Connects or verifies a Bitbucket Cloud workspace using the scoped read-only API token from the
 * server token file (`OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE`). Never accepts a raw token from the browser.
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
  const [submitted, setSubmitted] = useState(false);

  const trimmedWorkspace = bbWorkspace.trim();
  const trimmedEmail = accountEmail.trim();
  const parsedInterval = Number(intervalText.trim());
  const intervalValid = !scheduleEnabled || (/^[0-9]+$/.test(intervalText.trim()) && isInterval(parsedInterval));

  const workspaceError = trimmedWorkspace.length === 0
    ? "Enter the Bitbucket Cloud workspace slug or braced UUID."
    : !isValidWorkspaceSlug(trimmedWorkspace)
      ? "Use lowercase letters, digits, hyphens, underscores, or a braced UUID ({...})."
      : undefined;

  const emailError = trimmedEmail.length > 0 && !isValidEmail(trimmedEmail)
    ? "Enter a valid Atlassian account email address."
    : undefined;

  const intervalError = !intervalValid ? INTERVAL_RULE : undefined;
  const disabledReason = workspaceError ?? emailError ?? intervalError;

  const dirty = trimmedWorkspace !== initialWorkspace.trim()
    || trimmedEmail !== initialEmail.trim()
    || scheduleEnabled !== initialScheduleEnabled
    || (scheduleEnabled && intervalText.trim() !== initialInterval.trim());

  const title = existing?.connected
    ? "Verify or update Bitbucket Cloud workspace"
    : existing
      ? "Reconnect Bitbucket Cloud workspace"
      : "Connect Bitbucket Cloud workspace";

  const submitLabel = existing?.connected
    ? "Verify workspace"
    : existing
      ? "Reconnect workspace"
      : "Connect workspace";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason) return;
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
      subtitle="Reads the scoped read-only API token from the server token file. Tokens are never entered in the browser."
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <TextInput
        label="Bitbucket workspace"
        description="Workspace slug (lowercase letters, digits, hyphens, underscores) or braced workspace UUID."
        value={bbWorkspace}
        onChange={setBbWorkspace}
        isDisabled={busy}
        status={submitted && workspaceError ? { type: "error", message: workspaceError } : undefined}
      />
      <TextInput
        label="Atlassian account email"
        isOptional
        description="Optional email for Basic authentication with a scoped Atlassian API token."
        value={accountEmail}
        onChange={setAccountEmail}
        isDisabled={busy}
        status={submitted && emailError ? { type: "error", message: emailError } : undefined}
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
          isDisabled={busy}
          status={submitted && intervalError ? { type: "error", message: intervalError } : undefined}
        />
      )}
      <Text type="supporting" color="secondary">
        The API token is read on the server from <SettingCode value="OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE" /> and sealed at rest.
      </Text>
    </FormDrawer>
  );
}
