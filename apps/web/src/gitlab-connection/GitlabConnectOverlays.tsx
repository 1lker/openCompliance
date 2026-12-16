import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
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

const warningRuleText = () => connectorText("providers.gitlab.enterAWholeNumberFrom0ToOr", { v0: MAX_TOKEN_EXPIRY_WARNING_DAYS });
const intervalRuleText = () => connectorText("providers.common.enterAWholeNumberFrom1To", { v0: MAX_INTERVAL_HOURS });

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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
    ? tProvider("providers.gitlab.enterAValidGitLabOriginURLSuchAs")
    : !parsedWarning.ok
      ? tProvider("providers.gitlab.tokenExpiryWarningMustBeAWholeNumber2", { v0: MAX_TOKEN_EXPIRY_WARNING_DAYS })
      : scheduleEnabled && parsedInterval === null
        ? intervalRuleText()
        : undefined;

  const isDirty = trimmedBaseUrl !== initialBaseUrl.trim()
    || trimmedCaPem !== ""
    || warningDays.trim() !== initialWarning
    || scheduleEnabled !== initialScheduleEnabled
    || (scheduleEnabled && intervalText.trim() !== initialInterval);

  const title = mode === "verify"
    ? tProvider("providers.gitlab.verifyGitLabConnection")
    : mode === "reconnect"
      ? tProvider("providers.gitlab.reconnectGitLab")
      : tProvider("providers.gitlab.connectGitLab");

  const submitLabel = mode === "verify"
    ? tProvider("providers.common.verifyConnection")
    : mode === "reconnect"
      ? tProvider("providers.gitlab.reconnectGitLab")
      : tProvider("providers.gitlab.connectGitLab");

  const subtitle = tProvider("providers.gitlab.verifiesTheServerManagedReadApiTokenAnd");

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
        label={tProvider("providers.gitlab.gitlabBaseURL")}
        isOptional
        placeholder={DEFAULT_GITLAB_BASE_URL}
        description={mode === "verify"
          ? tProvider("providers.gitlab.leaveAsTheActiveInstanceURLToVerify")
          : tProvider("providers.gitlab.leaveEmptyForOrEnterASelfManaged", { v0: DEFAULT_GITLAB_BASE_URL })}
        value={baseUrl}
        onChange={setBaseUrl}
        isDisabled={busy}
        status={submitted && !urlValid
          ? { type: "error", message: tProvider("providers.gitlab.enterAValidGitLabOriginURLSuchAs") }
          : undefined}
      />

      <TextArea
        label={tProvider("providers.gitlab.privateCACertificatePEM")}
        isOptional
        rows={4}
        placeholder={tProvider("providers.gitlab.certificateHeader")}
        description={connection?.hasPrivateCa
          ? tProvider("providers.gitlab.aPrivateCABundleIsCurrentlyStoredOn")
          : tProvider("providers.gitlab.optionalPEMEncodedCABundleForSelfManaged")}
        value={caCertPem}
        onChange={setCaCertPem}
        isDisabled={busy}
      />

      <TextInput
        label={tProvider("providers.gitlab.tokenExpiryWarningDays")}
        isOptional
        type="text"
        inputMode="numeric"
        description={tProvider("providers.gitlab.optionalDaysBeforeTokenExpiry0ToTo", { v0: MAX_TOKEN_EXPIRY_WARNING_DAYS })}
        value={warningDays}
        onChange={setWarningDays}
        isDisabled={busy}
        status={submitted && !parsedWarning.ok
          ? { type: "error", message: tProvider("providers.gitlab.enterAWholeNumberFrom0To", { v0: MAX_TOKEN_EXPIRY_WARNING_DAYS }) }
          : undefined}
      />

      <CheckboxInput
        label={tProvider("providers.common.enableScheduledCollection")}
        description={tProvider("providers.gitlab.automaticallyCollectMergeRequestsAndProjectApprovalSettings")}
        value={scheduleEnabled}
        onChange={setScheduleEnabled}
        isDisabled={busy}
      />

      {scheduleEnabled && (
        <TextInput
          label={tProvider("providers.common.intervalHours")}
          type="text"
          inputMode="numeric"
          description={intervalRuleText()}
          value={intervalText}
          onChange={setIntervalText}
          isDisabled={busy}
          status={submitted && parsedInterval === null
            ? { type: "error", message: intervalRuleText() }
            : undefined}
        />
      )}
    </FormDrawer>
  );
}

/**
 * Connects, reconnects, or verifies GitLab using the server-managed read_api token file.
 * Never asks for or submits a raw access token in the browser.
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const [value, setValue] = useState(currentDays !== null ? String(currentDays) : "");
  const parsed = parseOptionalWarningDays(value);

  return (
    <FormDialog
      isOpen
      title={tProvider("providers.gitlab.tokenExpiryWarning")}
      subtitle={tProvider("providers.gitlab.surfaceAConnectionHealthWarningWhenTheGitLab")}
      submitLabel={tProvider("providers.gitlab.saveThreshold")}
      isSubmitting={busy}
      isSubmitDisabled={!parsed.ok}
      disabledReason={!parsed.ok ? warningRuleText() : undefined}
      error={error || undefined}
      onSubmit={() => {
        if (parsed.ok && !busy) onSave(parsed.value);
      }}
      onClose={onClose}
    >
      <TextInput
        label={tProvider("providers.gitlab.warningThresholdDays")}
        isOptional
        type="text"
        inputMode="numeric"
        description={warningRuleText()}
        value={value}
        onChange={setValue}
        isDisabled={busy}
      />
      <Text color="secondary">
        {tProvider("providers.gitlab.leaveEmptyToClearTheThreshold")}
      </Text>
    </FormDialog>
  );
}
