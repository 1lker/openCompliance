import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { MAX_WHOLE_NUMBER, type ParameterValue, type TestSetting } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useLeftFields } from "../ui/feedback";
import { Facts, MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  AUTH_KIND_LABELS,
  isManagedIdentity,
  isValidApproverId,
  isValidGuid,
  isValidOrganization,
  isValidTenantId,
  repoFullName,
  requiresTenantAndClient,
  shortBranch,
  type RetroApprovalError,
} from "./model";
import type {
  AzureDevopsAuthKind,
  AzureDevopsConnectionDetails,
  AzureDevopsConnectRequest,
  AzureDevopsRepository,
  AzureDevopsRepositoryDecision,
  AzureDevopsRepositoryDecisionRequest,
  AzureDevopsRetrospectiveApprovalRequest,
} from "./transport";

const intervalRuleText = () => connectorText("providers.common.enterAWholeNumberFrom1To", { v0: MAX_INTERVAL_HOURS });
const daysRuleText = () => connectorText("providers.common.aWholeNumberOfDaysFrom0To", { v0: MAX_WHOLE_NUMBER });

function parseWholeNumber(text: string, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) && value <= max ? value : null;
}

/** Connects or re-verifies an Azure DevOps Services organisation using server-configured credentials only. */
export function ConnectDrawer({
  isOpen,
  authKind,
  current,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  isOpen: boolean;
  authKind: AzureDevopsAuthKind | null;
  current: AzureDevopsConnectionDetails | null;
  busy: boolean;
  error: string;
  onSubmit: (request: AzureDevopsConnectRequest) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const effectiveAuthKind = authKind ?? current?.authKind ?? null;
  const needsEntraIds = requiresTenantAndClient(effectiveAuthKind);
  const managedIdentity = isManagedIdentity(effectiveAuthKind);

  const initialOrg = current?.organization ?? "";
  const initialTenant = current?.tenantId ?? "";
  const initialClient = current?.clientId ?? "";
  const initialScheduleOn = current?.schedule?.enabled ?? false;
  const initialInterval = String(current?.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS);
  const initialAuditingOff = current?.auditingPolicyConfirmed === "off";

  const [organization, setOrganization] = useState(initialOrg);
  const [tenantId, setTenantId] = useState(initialTenant);
  const [clientId, setClientId] = useState(initialClient);
  const [scheduleEnabled, setScheduleEnabled] = useState(initialScheduleOn);
  const [intervalText, setIntervalText] = useState(initialInterval);
  const [auditingOff, setAuditingOff] = useState(initialAuditingOff);
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"organization" | "tenant" | "client" | "interval">();
  const shows = (field: "organization" | "tenant" | "client" | "interval") => submitted || left.has(field);

  const trimmedOrg = organization.trim();
  const trimmedTenant = tenantId.trim();
  const trimmedClient = clientId.trim();
  const parsedInterval = parseWholeNumber(intervalText, MAX_INTERVAL_HOURS);
  const intervalValid = parsedInterval !== null && isInterval(parsedInterval);

  const orgValid = isValidOrganization(trimmedOrg);
  const tenantValid = !needsEntraIds || isValidTenantId(trimmedTenant);
  const clientValid = !needsEntraIds || isValidGuid(trimmedClient);

  const valid = orgValid && tenantValid && clientValid && (!scheduleEnabled || intervalValid);

  const isDirty =
    trimmedOrg !== initialOrg
    || (needsEntraIds && (trimmedTenant !== initialTenant || trimmedClient !== initialClient))
    || scheduleEnabled !== initialScheduleOn
    || (scheduleEnabled && intervalText.trim() !== initialInterval)
    || auditingOff !== initialAuditingOff;

  const isReconnect = current !== null;
  const title = current?.disconnected
    ? tProvider("providers.azureDevops.reconnectAzureDevOps")
    : isReconnect
      ? tProvider("providers.azureDevops.verifyOrChangeConnection")
      : tProvider("providers.azureDevops.connectAzureDevOps");
  const submitLabel = current?.disconnected
    ? tProvider("providers.common.reconnect")
    : isReconnect
      ? tProvider("providers.azureDevops.verifyAndSave")
      : tProvider("providers.azureDevops.connectAndVerify");

  const authSummary = effectiveAuthKind
    ? tProvider("providers.azureDevops.credentialsAreReadOnTheServerViaNo", { v0: AUTH_KIND_LABELS[effectiveAuthKind] })
    : tProvider("providers.azureDevops.credentialsAreReadFromTheServerConfigurationNo");

  function handleSubmit() {
    setSubmitted(true);
    if (busy || !valid) return;
    const payload: AzureDevopsConnectRequest = {
      organization: trimmedOrg,
      scheduleEnabled,
      ...(scheduleEnabled && parsedInterval !== null ? { intervalHours: parsedInterval } : {}),
      ...(needsEntraIds ? { tenantId: trimmedTenant, clientId: trimmedClient } : {}),
      ...(auditingOff ? { auditingPolicyConfirmed: "off" } : {}),
    };
    onSubmit(payload);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={title}
      subtitle={authSummary}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <TextInput
        label={tProvider("providers.azureDevops.organisation")}
        description={tProvider("providers.azureDevops.theAzureDevOpsServicesOrganisationNameFromDev")}
        value={organization}
        onChange={setOrganization}
        onBlur={() => leave("organization")}
        isDisabled={busy}
        status={shows("organization") && !orgValid
          ? {
            type: "error",
            message: trimmedOrg
              ? tProvider("providers.azureDevops.use1To49ASCIILettersNumbersOr")
              : tProvider("providers.azureDevops.enterTheAzureDevOpsOrganisationName"),
          }
          : undefined}
      />

      {needsEntraIds && (
        <>
          <TextInput
            label={tProvider("providers.azureDevops.microsoftEntraTenantID")}
            description={tProvider("providers.azureDevops.tenantGUIDOrVerifiedDomainNameForExample")}
            value={tenantId}
            onChange={setTenantId}
            onBlur={() => leave("tenant")}
            isDisabled={busy}
            status={shows("tenant") && !tenantValid
              ? { type: "error", message: trimmedTenant ? tProvider("providers.azureDevops.enterAValidTenantGUIDOrVerifiedDomain") : tProvider("providers.azureDevops.enterTheTenantGUIDOrVerifiedDomain") }
              : undefined}
          />
          <TextInput
            label={tProvider("providers.azureDevops.microsoftEntraApplicationClientID")}
            description={tProvider("providers.azureDevops.applicationClientIDGUIDOfTheServicePrincipal")}
            value={clientId}
            onChange={setClientId}
            onBlur={() => leave("client")}
            isDisabled={busy}
            status={shows("client") && !clientValid
              ? { type: "error", message: trimmedClient ? tProvider("providers.azureDevops.enterAValidApplicationClientIDGUID") : tProvider("providers.azureDevops.enterTheApplicationClientID") }
              : undefined}
          />
        </>
      )}

      {managedIdentity && (
        <Text color="secondary">
          {tProvider("providers.azureDevops.managedIdentityAuthenticationIsConfiguredOnTheServer")}
        </Text>
      )}

      <CheckboxInput
        label={tProvider("providers.common.enableScheduledCollection")}
        description={tProvider("providers.azureDevops.runChecksAutomaticallyAtAFixedUTCInterval")}
        value={scheduleEnabled}
        isDisabled={busy}
        onChange={setScheduleEnabled}
      />

      {scheduleEnabled && (
        <TextInput
          label={tProvider("providers.common.intervalHours")}
          type="text"
          inputMode="numeric"
          description={intervalRuleText()}
          value={intervalText}
          onChange={setIntervalText}
          onBlur={() => leave("interval")}
          isDisabled={busy}
          status={shows("interval") && !intervalValid ? { type: "error", message: intervalRuleText() } : undefined}
        />
      )}

      <CheckboxInput
        label={tProvider("providers.azureDevops.confirmOrganisationAuditingIsTurnedOff")}
        description={tProvider("providers.azureDevops.checkOnlyWhenAzureDevOpsOrganisationAuditingIs")}
        value={auditingOff}
        isDisabled={busy}
        onChange={setAuditingOff}
      />
    </FormDrawer>
  );
}

function initialRepositoryDecision(repository: AzureDevopsRepository): AzureDevopsRepositoryDecision | "" {
  if (!repository.accessible) return "out_of_scope";
  if (repository.decision === "selected" || repository.decision === "out_of_scope") return repository.decision;
  return "";
}

/** Selects a repository with its production branch, or marks it out of scope with a recorded reason. */
export function RepositoryDecisionDrawer({
  repository,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  repository: AzureDevopsRepository;
  busy: boolean;
  error: string;
  onSubmit: (request: AzureDevopsRepositoryDecisionRequest) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const initialDecision = initialRepositoryDecision(repository);
  const initialBranch = shortBranch(repository.productionBranch ?? repository.defaultBranch);
  const initialReason = repository.outOfScopeReason ?? "";

  const [decision, setDecision] = useState<AzureDevopsRepositoryDecision | "">(initialDecision);
  const [branch, setBranch] = useState(initialBranch);
  const [reason, setReason] = useState(initialReason);
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"reason">();

  const trimmedBranch = branch.trim();
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const decisionProblem = decision === "" ? tProvider("providers.common.chooseADecision") : "";
  const reasonProblem = decision === "out_of_scope"
    ? reasonLength === 0
      ? tProvider("providers.common.enterAReasonForMarkingThisRepositoryOut")
      : reasonLength > TEXT_MAX
        ? tProvider("providers.common.useUpToCharacters", { v0: formatNumber(TEXT_MAX) })
        : ""
    : "";

  const isDirty =
    decision !== initialDecision
    || (decision === "selected" && trimmedBranch !== initialBranch)
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel =
    decision === "selected"
      ? tProvider("providers.common.selectRepository")
      : decision === "out_of_scope"
        ? tProvider("providers.common.markOutOfScope")
        : tProvider("providers.common.saveDecision");

  function handleSubmit() {
    setSubmitted(true);
    if (busy || decisionProblem || reasonProblem || decision === "") return;
    if (decision === "selected") {
      onSubmit({
        decision: "selected",
        ...(trimmedBranch ? { productionBranch: trimmedBranch } : {}),
      });
      return;
    }
    onSubmit({
      decision: "out_of_scope",
      reason: trimmedReason,
    });
  }

  return (
    <FormDrawer
      isOpen
      title={tProvider("providers.common.decideRepository")}
      subtitle={tProvider("providers.azureDevops.savesYourScopeDecisionForItIsRecorded", { v0: repoFullName(repository) })}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Facts placement="stack">
        <MetadataListItem label={tProvider("providers.common.project")}>{repository.projectName}</MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.repository")}>
          <MachineText>{repository.name}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.defaultBranch")}>
          {repository.defaultBranch ? <MachineText>{shortBranch(repository.defaultBranch)}</MachineText> : tProvider("providers.common.notReported")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.lastSeen")}>
          <DateText value={repository.lastSeenAt} withTime />
        </MetadataListItem>
      </Facts>

      <RadioList
        label={tProvider("providers.common.decision")}
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as AzureDevopsRepositoryDecision)}
        status={submitted && decisionProblem ? { type: "error", message: decisionProblem } : undefined}
      >
        <RadioListItem
          value="selected"
          label={tProvider("providers.common.selectThisRepository")}
          isDisabled={!repository.accessible}
          description={
            repository.accessible
              ? tProvider("providers.azureDevops.includeThisRepositoryInPullRequestBranchPolicy")
              : tProvider("providers.azureDevops.azureDevOpsNoLongerListsThisRepositorySo")
          }
        />
        <RadioListItem
          value="out_of_scope"
          label={tProvider("providers.common.markOutOfScope")}
          description={tProvider("providers.azureDevops.excludeThisRepositoryFromCollectionAndRecordWhy")}
        />
      </RadioList>

      {decision === "selected" && (
        <TextInput
          label={tProvider("providers.common.productionBranch")}
          isOptional
          description={tProvider("providers.azureDevops.branchNameOrFullRefForExampleMain")}
          value={branch}
          onChange={setBranch}
          isDisabled={busy}
        />
      )}

      {decision === "out_of_scope" && (
        <TextArea
          label={tProvider("providers.common.reason")}
          description={tProvider("providers.common.upToCharacters", { v0: formatNumber(TEXT_MAX) })}
          value={reason}
          onChange={setReason}
          onBlur={() => leave("reason")}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={(submitted || left.has("reason")) && reasonProblem ? { type: "error", message: reasonProblem } : undefined}
        />
      )}
    </FormDrawer>
  );
}

export type RetroApprovalInitialTarget = {
  repositoryId?: string;
  pullRequestId?: number;
};

/** Records a server-timestamped retrospective approval for an emergency pull request. */
export function RetrospectiveApprovalDrawer({
  isOpen,
  repositories,
  initial,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  isOpen: boolean;
  repositories: readonly AzureDevopsRepository[];
  initial: RetroApprovalInitialTarget | null;
  busy: boolean;
  error: RetroApprovalError | null;
  onSubmit: (request: AzureDevopsRetrospectiveApprovalRequest) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const defaultRepoId = initial?.repositoryId ?? repositories[0]?.repositoryId ?? "";
  const defaultPrId = initial?.pullRequestId ? String(initial.pullRequestId) : "";

  const [repositoryId, setRepositoryId] = useState(defaultRepoId);
  const [pullRequestIdText, setPullRequestIdText] = useState(defaultPrId);
  const [approverAdoId, setApproverAdoId] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"pullRequest" | "approver" | "reason">();
  const shows = (field: "pullRequest" | "approver" | "reason") => submitted || left.has(field);

  const trimmedPr = pullRequestIdText.trim();
  const parsedPr = /^[1-9][0-9]*$/.test(trimmedPr) ? Number(trimmedPr) : null;
  const prValid = parsedPr !== null && Number.isSafeInteger(parsedPr) && parsedPr > 0;
  const trimmedApprover = approverAdoId.trim();
  const approverValid = isValidApproverId(trimmedApprover);
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const reasonValid = reasonLength > 0 && reasonLength <= TEXT_MAX;
  const valid = Boolean(repositoryId) && prValid && approverValid && reasonValid;

  const isDirty =
    repositoryId !== defaultRepoId
    || trimmedPr !== defaultPrId
    || trimmedApprover.length > 0
    || trimmedReason.length > 0;

  const bannerError = error && !error.field ? error.message : undefined;
  const approverStatus = error?.field === "approverAdoId"
    ? { type: "error" as const, message: error.message }
    : shows("approver") && !approverValid
      ? {
        type: "error" as const,
        message: trimmedApprover
          ? tProvider("providers.azureDevops.enterAValidAzureDevOpsIdentityGUIDOr")
          : tProvider("providers.azureDevops.enterTheApproverSAzureDevOpsIDOr"),
      }
      : undefined;
  const prStatus = error?.field === "pullRequestId"
    ? { type: "error" as const, message: error.message }
    : shows("pullRequest") && !prValid
      ? { type: "error" as const, message: tProvider("providers.common.enterAPositivePullRequestNumber") }
      : undefined;
  const reasonStatus = error?.field === "reason"
    ? { type: "error" as const, message: error.message }
    : shows("reason") && !reasonValid
      ? { type: "error" as const, message: tProvider("providers.azureDevops.enterAReasonUpToCharacters", { v0: formatNumber(TEXT_MAX) }) }
      : undefined;
  const repositoryStatus = submitted && !repositoryId ? { type: "error" as const, message: tProvider("providers.common.chooseARepository") } : undefined;

  function handleSubmit() {
    setSubmitted(true);
    if (busy || !valid || parsedPr === null) return;
    onSubmit({
      repositoryId,
      pullRequestId: parsedPr,
      approverAdoId: trimmedApprover,
      reason: trimmedReason,
    });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={tProvider("providers.common.recordRetrospectiveApproval")}
      subtitle={tProvider("providers.azureDevops.stampsAnIndependentRetrospectiveApprovalServerSideIn")}
      size="wide"
      submitLabel={tProvider("providers.common.recordApproval")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={bannerError}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label={tProvider("providers.common.repository")}
        description={tProvider("providers.azureDevops.discoveredRepositoryContainingTheEmergencyPullRequest")}
        value={repositoryId || undefined}
        isRequired
        isDisabled={busy}
        status={repositoryStatus}
        options={repositories.map((repo) => ({
          value: repo.repositoryId,
          label: repoFullName(repo),
          description: repo.projectName,
        }))}
        onChange={setRepositoryId}
      />

      <TextInput
        label={tProvider("providers.common.pullRequestNumber")}
        type="text"
        inputMode="numeric"
        description={tProvider("providers.azureDevops.theAzureDevOpsPullRequestIDPositiveInteger")}
        value={pullRequestIdText}
        onChange={setPullRequestIdText}
        onBlur={() => leave("pullRequest")}
        isDisabled={busy}
        status={prStatus}
      />

      <TextInput
        label={tProvider("providers.azureDevops.azureDevOpsIdentityGUIDOrEmail")}
        description={tProvider("providers.azureDevops.guidOrEmailUPNOfAnIdentityRead")}
        value={approverAdoId}
        onChange={setApproverAdoId}
        onBlur={() => leave("approver")}
        isDisabled={busy}
        status={approverStatus}
      />

      <TextArea
        label={tProvider("providers.common.reason")}
        description={tProvider("providers.common.whyThisEmergencyChangeWasApprovedRetrospectivelyUp", { v0: formatNumber(TEXT_MAX) })}
        value={reason}
        onChange={setReason}
        onBlur={() => leave("reason")}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={reasonStatus}
      />
    </FormDrawer>
  );
}

/** Single-fact dialog for changing `emergency_label` or `retrospective_approval_days` (DESIGN-GATE check 3). */
export function EmergencySettingDialog({
  setting,
  busy,
  error,
  onSave,
  onClose,
}: {
  setting: TestSetting;
  busy: boolean;
  error: string;
  onSave: (value: ParameterValue) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const currentValue = setting.current.state === "operator" || setting.current.state === "default"
    ? setting.current.value
    : null;
  const [label, setLabel] = useState(currentValue?.kind === "label" ? currentValue.label : "");
  const [daysText, setDaysText] = useState(currentValue?.kind === "days" ? String(currentValue.days) : "");

  const parsedValue: ParameterValue | null = setting.kind === "label"
    ? label.trim().length > 0 ? { kind: "label", label: label.trim() } : null
    : setting.kind === "days"
      ? (() => {
        const parsed = parseWholeNumber(daysText, MAX_WHOLE_NUMBER);
        return parsed === null ? null : { kind: "days", days: parsed };
      })()
      : null;

  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"value">();
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  const problem = (submitted || left.has("value")) && parsedValue === null
    ? { type: "error" as const, message: setting.kind === "label" ? tProvider("providers.azureDevops.enterAPullRequestLabel") : daysRuleText() }
    : undefined;

  return (
    <FormDialog
      isOpen
      title={tProvider("providers.common.change", { v0: setting.label.toLowerCase() })}
      subtitle={setting.description}
      submitLabel={tProvider("providers.common.saveSetting")}
      isSubmitting={busy}
      error={error || undefined}
      formRef={form}
      onSubmit={() => {
        if (busy) return;
        setSubmitted(true);
        if (parsedValue === null) {
          setFocusInvalid((count) => count + 1);
          return;
        }
        onSave(parsedValue);
      }}
      onClose={onClose}
    >
      {setting.kind === "label" && (
        <TextInput
          label={tProvider("providers.common.label")}
          description={setting.nameHint || tProvider("providers.azureDevops.pullRequestLabelNameInAzureDevOps")}
          value={label}
          onChange={setLabel}
          onBlur={() => leave("value")}
          isDisabled={busy}
          status={problem}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label={tProvider("providers.common.days")}
          type="text"
          inputMode="numeric"
          description={daysRuleText()}
          value={daysText}
          onChange={setDaysText}
          onBlur={() => leave("value")}
          isDisabled={busy}
          status={problem}
        />
      )}
      <Text color="secondary">
        {tProvider("providers.azureDevops.theNextRunJudgesWithTheNewValue")}
      </Text>
    </FormDialog>
  );
}

/** Single-fact dialog for updating operator confirmation of organisation auditing (`auditingPolicyConfirmed`). */
export function AuditingPolicyDialog({
  confirmedOff,
  busy,
  error,
  onSave,
  onClose,
}: {
  confirmedOff: boolean;
  busy: boolean;
  error: string;
  onSave: (confirmedOff: boolean) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const [off, setOff] = useState(confirmedOff);

  return (
    <FormDialog
      isOpen
      title={tProvider("providers.azureDevops.organisationAuditingConfirmation")}
      subtitle={tProvider("providers.azureDevops.azureDevOpsCannotDistinguishDisabledAuditingFromAn")}
      submitLabel={tProvider("providers.azureDevops.saveConfirmation")}
      isSubmitting={busy}
      error={error || undefined}
      onSubmit={() => {
        if (!busy) onSave(off);
      }}
      onClose={onClose}
    >
      <CheckboxInput
        label={tProvider("providers.azureDevops.confirmOrganisationAuditingIsTurnedOff")}
        description={tProvider("providers.azureDevops.whenCheckedTheOrganisationAuditingCheckFailsExplicitly")}
        value={off}
        isDisabled={busy}
        onChange={setOff}
      />
    </FormDialog>
  );
}
