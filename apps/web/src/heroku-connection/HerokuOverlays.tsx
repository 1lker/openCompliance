import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState } from "react";
import { fieldStatus } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  applyParameterDraft,
  isParameterDraftDirty,
  isSelectablePlan,
  parameterDraftFrom,
  SELECTABLE_PLAN_OPTIONS,
  validateParameterDraft,
  type ParameterDraft,
  type ParameterField,
  type SelectableHerokuPlan,
} from "./rules";
import type { HerokuConnectRequest, HerokuParameters } from "./transport";

export type HerokuConnectDialogMode = "connect" | "reconnect" | "plan";

const CONNECT_TITLES: Record<HerokuConnectDialogMode, string> = {
  connect: "Connect Heroku",
  reconnect: "Reconnect Heroku",
  plan: "Change Heroku plan",
};

const CONNECT_SUBMIT_LABELS: Record<HerokuConnectDialogMode, string> = {
  connect: "Connect Heroku",
  reconnect: "Reconnect Heroku",
  plan: "Save plan",
};

/**
 * Connects, reconnects, or updates the plan tier for Heroku using the server's read-only OAuth token file.
 * Optional plan tier override sits in a single-field dialog; no credential ever enters the browser.
 */
export function HerokuConnectDialog({
  mode,
  initialPlan = null,
  busy,
  error,
  onConnect,
  onClose,
}: {
  mode: HerokuConnectDialogMode;
  initialPlan?: SelectableHerokuPlan | null;
  busy: boolean;
  error: string;
  onConnect: (request: HerokuConnectRequest) => void;
  onClose: () => void;
}) {
  const [plan, setPlan] = useState<SelectableHerokuPlan | null>(initialPlan);

  return (
    <FormDialog
      title={CONNECT_TITLES[mode]}
      subtitle="Reads the server's read-only Heroku OAuth token file, verifies account access, and seals the token for collection."
      onClose={onClose}
      onSubmit={() => {
        if (!busy) onConnect(plan ? { plan } : {});
      }}
      submitLabel={CONNECT_SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      error={error || undefined}
    >
      <Selector
        label="Plan tier"
        description="Leave empty to detect the Heroku plan automatically when connecting."
        value={plan}
        options={SELECTABLE_PLAN_OPTIONS}
        hasClear
        isOptional
        isDisabled={busy}
        onChange={(value) => setPlan(isSelectablePlan(value) ? value : null)}
      />
    </FormDialog>
  );
}

/**
 * Form drawer for optional organisation rule parameters stored on the Heroku connection
 * and copied verbatim into every run receipt.
 */
export function HerokuParametersDrawer({
  isOpen,
  parameters,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  parameters: HerokuParameters;
  busy: boolean;
  error: string;
  onSave: (next: HerokuParameters) => void;
  onClose: () => void;
}) {
  const [wasOpen, setWasOpen] = useState(isOpen);
  const [openedParams, setOpenedParams] = useState<HerokuParameters>(parameters);
  const [openedDraft, setOpenedDraft] = useState<ParameterDraft>(() => parameterDraftFrom(parameters));
  const [draft, setDraft] = useState<ParameterDraft>(openedDraft);
  const [touched, setTouched] = useState<ReadonlySet<ParameterField>>(() => new Set());

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      const nextInitial = parameterDraftFrom(parameters);
      setOpenedParams(parameters);
      setOpenedDraft(nextInitial);
      setDraft(nextInitial);
      setTouched(new Set());
    }
  }

  const problem = useMemo(() => validateParameterDraft(draft), [draft]);
  const isDirty = isParameterDraftDirty(openedParams, openedDraft, draft, touched);

  function setField<K extends keyof ParameterDraft>(key: K, value: ParameterDraft[K]) {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setTouched((prev) => {
      if (prev.has(key)) return prev;
      const next = new Set(prev);
      next.add(key);
      return next;
    });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Edit rule parameters"
      subtitle="Optional thresholds and allowlists stored on this connection and copied into every run receipt."
      size="wide"
      submitLabel="Save parameters"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={problem?.message}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (!problem && !busy) onSave(applyParameterDraft(parameters, draft, touched));
      }}
    >
      <TextArea
        label="Production apps"
        description="Comma- or newline-separated Heroku app names treated as production."
        value={draft.productionApps}
        onChange={(value) => setField("productionApps", value)}
        rows={2}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label="Allowed email domains"
        description="Organisation domains allowed for Enterprise and Team members."
        value={draft.allowedEmailDomains}
        onChange={(value) => setField("allowedEmailDomains", value)}
        rows={2}
        isOptional
        isDisabled={busy}
      />
      <TextInput
        label="Leaver grace days"
        description="Days after an HR end date before remaining Heroku access fails."
        type="text"
        inputMode="numeric"
        value={draft.leaverGraceDays}
        onChange={(value) => setField("leaverGraceDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "leaverGraceDays")}
      />
      <TextInput
        label="Min team admins"
        type="text"
        inputMode="numeric"
        value={draft.minTeamAdmins}
        onChange={(value) => setField("minTeamAdmins", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minTeamAdmins")}
      />
      <TextInput
        label="Max team admins"
        type="text"
        inputMode="numeric"
        value={draft.maxTeamAdmins}
        onChange={(value) => setField("maxTeamAdmins", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxTeamAdmins")}
      />
      <TextInput
        label="Min enterprise managers"
        type="text"
        inputMode="numeric"
        value={draft.minEnterpriseManagers}
        onChange={(value) => setField("minEnterpriseManagers", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minEnterpriseManagers")}
      />
      <TextInput
        label="Max enterprise managers"
        type="text"
        inputMode="numeric"
        value={draft.maxEnterpriseManagers}
        onChange={(value) => setField("maxEnterpriseManagers", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxEnterpriseManagers")}
      />
      <TextInput
        label="Max invitation age (days)"
        type="text"
        inputMode="numeric"
        value={draft.maxPendingInvitationDays}
        onChange={(value) => setField("maxPendingInvitationDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxPendingInvitationDays")}
      />
      <TextInput
        label="Max OAuth token age (days)"
        type="text"
        inputMode="numeric"
        value={draft.maxTokenAgeDays}
        onChange={(value) => setField("maxTokenAgeDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxTokenAgeDays")}
      />
      <TextInput
        label="Min archive retention (months)"
        type="text"
        inputMode="numeric"
        value={draft.minArchiveMonths}
        onChange={(value) => setField("minArchiveMonths", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minArchiveMonths")}
      />
      <TextInput
        label="Min SNI cert days remaining"
        type="text"
        inputMode="numeric"
        value={draft.minCertDaysRemaining}
        onChange={(value) => setField("minCertDaysRemaining", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minCertDaysRemaining")}
      />
      <TextInput
        label="Min IPv4 CIDR prefix length"
        description="Prefix length from 0 to 32 for Private Space inbound rulesets."
        type="text"
        inputMode="numeric"
        value={draft.minIpv4PrefixLength}
        onChange={(value) => setField("minIpv4PrefixLength", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minIpv4PrefixLength")}
      />
      <CheckboxInput
        label="Require OAuth token expiry"
        description="Fail when any calling-account OAuth authorization has no expiry."
        value={draft.requireTokenExpiry}
        onChange={(value) => setField("requireTokenExpiry", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label="Require Shield Private Space"
        description="Require production apps to run in a Shield Private Space where available."
        value={draft.requireShieldSpace}
        onChange={(value) => setField("requireShieldSpace", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label="Require production Postgres HA"
        description="Fail when a production Postgres database runs below a High Availability tier."
        value={draft.requireProductionHa}
        onChange={(value) => setField("requireProductionHa", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label="Fail on deprecated stacks"
        description="Treat active apps on deprecated Heroku stacks as failed instead of insufficient evidence."
        value={draft.failOnDeprecatedStack}
        onChange={(value) => setField("failOnDeprecatedStack", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label="Fail on add-on allowlist exceptions"
        description="Fail when a team runs active add-ons outside its allowed add-on services list."
        value={draft.failOnAllowlistExceptions}
        onChange={(value) => setField("failOnAllowlistExceptions", value)}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
