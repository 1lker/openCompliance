import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  DEFAULT_GITLAB_BASE_URL,
  MAX_TOKEN_EXPIRY_WARNING_DAYS,
  type GitlabConnectRequest,
  type GitlabConnectionDetails,
} from "./transport";

export type GitlabConnectDrawerMode = "connect" | "reconnect" | "verify";

const WARNING_RULE = `Enter a whole number from 0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS}, or leave empty to clear.`;
const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

function parseOptionalWarningDays(raw: string): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (trimmed === "") return { ok: true, value: null };
  if (!/^[0-9]+$/.test(trimmed)) return { ok: false };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > MAX_TOKEN_EXPIRY_WARNING_DAYS) {
    return { ok: false };
  }
  return { ok: true, value: parsed };
}

function parseIntervalHours(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return isInterval(parsed) ? parsed : null;
}

function isValidUrlInput(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed === "") return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function GitlabConnectDrawerInner({
  mode,
  connection,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  mode: GitlabConnectDrawerMode;
  connection: GitlabConnectionDetails | null;
  busy: boolean;
  error: string;
  onSubmit: (request: GitlabConnectRequest) => void;
  onClose: () => void;
}) {
  const initialBaseUrl = connection?.baseUrl ?? "";
  const initialWarning = connection?.tokenExpiryWarningDays != null ? String(connection.tokenExpiryWarningDays) : "";
  const initialScheduleEnabled = connection?.scheduleEnabled ?? false;
  const initialInterval = String(connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS);

  const [baseUrl, setBaseUrl] = useState(initialBaseUrl);
  const [caCertPem, setCaCertPem] = useState("");
  const [warningDays, setWarningDays] = useState(initialWarning);
  const [scheduleEnabled, setScheduleEnabled] = useState(initialScheduleEnabled);
  const [intervalText, setIntervalText] = useState(initialInterval);
  const [submitted, setSubmitted] = useState(false);

  const trimmedBaseUrl = baseUrl.trim();
  const trimmedCaPem = caCertPem.trim();
  const urlValid = isValidUrlInput(trimmedBaseUrl);
  const parsedWarning = parseOptionalWarningDays(warningDays);
  const parsedInterval = parseIntervalHours(intervalText);

  const disabledReason = !urlValid
    ? "Enter a valid GitLab origin URL (such as https://gitlab.com)."
    : !parsedWarning.ok
      ? `Token expiry warning must be a whole number from 0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS}.`
      : scheduleEnabled && parsedInterval === null
        ? INTERVAL_RULE
        : undefined;

  const isDirty = trimmedBaseUrl !== initialBaseUrl.trim()
    || trimmedCaPem !== ""
    || warningDays.trim() !== initialWarning
    || scheduleEnabled !== initialScheduleEnabled
    || (scheduleEnabled && intervalText.trim() !== initialInterval);

  const title = mode === "verify"
    ? "Verify GitLab connection"
    : mode === "reconnect"
      ? "Reconnect GitLab"
      : "Connect GitLab";

  const submitLabel = mode === "verify"
    ? "Verify connection"
    : mode === "reconnect"
      ? "Reconnect GitLab"
      : "Connect GitLab";

  const subtitle = "Verifies the read_api token from OPEN_COMPLIANCE_GITLAB_TOKEN_FILE on the server and discovers accessible projects. No token is entered in the browser.";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason || !parsedWarning.ok) return;
    const request: GitlabConnectRequest = {
      ...(trimmedBaseUrl !== "" ? { baseUrl: trimmedBaseUrl } : {}),
      ...(trimmedCaPem !== "" ? { caCertPem: trimmedCaPem } : {}),
      ...(parsedWarning.value !== null ? { tokenExpiryWarningDays: parsedWarning.value } : {}),
      scheduleEnabled,
      ...(scheduleEnabled && parsedInterval !== null ? { intervalHours: parsedInterval } : {}),
    };
    onSubmit(request);
  }

  return (
    <FormDrawer
      isOpen
      size="wide"
      title={title}
      subtitle={subtitle}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <TextInput
        label="GitLab base URL"
        isOptional
        placeholder={DEFAULT_GITLAB_BASE_URL}
        description={mode === "verify"
          ? "Leave as the active instance URL to verify and rediscover projects. Disconnect first before switching to a different GitLab instance."
          : `Leave empty for ${DEFAULT_GITLAB_BASE_URL}, or enter a self-managed HTTPS origin.`}
        value={baseUrl}
        onChange={setBaseUrl}
        isDisabled={busy}
        status={submitted && !urlValid
          ? { type: "error", message: "Enter a valid GitLab origin URL (such as https://gitlab.com)." }
          : undefined}
      />

      <TextArea
        label="Private CA certificate (PEM)"
        isOptional
        rows={4}
        placeholder="-----BEGIN CERTIFICATE-----"
        description={connection?.hasPrivateCa
          ? "A private CA bundle is currently stored on the server. Paste the PEM certificate bundle again when verifying or reconnecting a self-managed instance that relies on it."
          : "Optional PEM-encoded CA bundle for self-managed GitLab TLS verification."}
        value={caCertPem}
        onChange={setCaCertPem}
        isDisabled={busy}
      />

      <TextInput
        label="Token expiry warning (days)"
        isOptional
        type="text"
        inputMode="numeric"
        description={`Optional days before token expiry (0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS}) to surface a health warning without changing check results.`}
        value={warningDays}
        onChange={setWarningDays}
        isDisabled={busy}
        status={submitted && !parsedWarning.ok
          ? { type: "error", message: `Enter a whole number from 0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS}.` }
          : undefined}
      />

      <CheckboxInput
        label="Enable scheduled collection"
        description="Automatically collect merge requests and project approval settings on a repeating UTC interval."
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
          status={submitted && parsedInterval === null
            ? { type: "error", message: INTERVAL_RULE }
            : undefined}
        />
      )}
    </FormDrawer>
  );
}

/**
 * Connects, reconnects, or verifies GitLab using the server's `OPEN_COMPLIANCE_GITLAB_TOKEN_FILE`
 * secret file. Never asks for or submits a raw access token in the browser.
 */
export function GitlabConnectDrawer({
  mode,
  connection,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  mode: GitlabConnectDrawerMode | null;
  connection: GitlabConnectionDetails | null;
  busy: boolean;
  error: string;
  onSubmit: (request: GitlabConnectRequest) => void;
  onClose: () => void;
}) {
  return (
    <OverlayPresence value={mode}>
      {(activeMode) => (
        <GitlabConnectDrawerInner
          key={activeMode}
          mode={activeMode}
          connection={connection}
          busy={busy}
          error={error}
          onSubmit={onSubmit}
          onClose={onClose}
        />
      )}
    </OverlayPresence>
  );
}

/** Single-fact dialog to update or clear GitLab's `tokenExpiryWarningDays` threshold (DESIGN-GATE check 3). */
export function TokenExpiryWarningDialog({
  currentDays,
  busy,
  error,
  onSave,
  onClose,
}: {
  currentDays: number | null;
  busy: boolean;
  error: string;
  onSave: (days: number | null) => void;
  onClose: () => void;
}) {
  const [value, setValue] = useState(currentDays !== null ? String(currentDays) : "");
  const parsed = parseOptionalWarningDays(value);

  return (
    <FormDialog
      isOpen
      title="Token expiry warning"
      subtitle="Surface a connection health warning when the GitLab token approaches expiry. Never alters check outcomes."
      submitLabel="Save threshold"
      isSubmitting={busy}
      isSubmitDisabled={!parsed.ok}
      disabledReason={!parsed.ok ? WARNING_RULE : undefined}
      error={error || undefined}
      onSubmit={() => {
        if (parsed.ok && !busy) onSave(parsed.value);
      }}
      onClose={onClose}
    >
      <TextInput
        label="Warning threshold (days)"
        isOptional
        type="text"
        inputMode="numeric"
        description={WARNING_RULE}
        value={value}
        onChange={setValue}
        isDisabled={busy}
      />
      <Text color="secondary">
        Leave empty to clear the threshold.
      </Text>
    </FormDialog>
  );
}
