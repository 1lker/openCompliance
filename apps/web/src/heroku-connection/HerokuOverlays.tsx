import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState } from "react";
import { fieldStatus } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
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
  get connect() { return connectorText("providers.heroku.connectHeroku"); },
  get reconnect() { return connectorText("providers.heroku.reconnectHeroku"); },
  get plan() { return connectorText("providers.heroku.changeHerokuPlan"); },
};

const CONNECT_SUBMIT_LABELS: Record<HerokuConnectDialogMode, string> = {
  get connect() { return connectorText("providers.heroku.connectHeroku"); },
  get reconnect() { return connectorText("providers.heroku.reconnectHeroku"); },
  get plan() { return connectorText("providers.heroku.savePlan"); },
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
  const { t } = useTranslation("evidence-connectors");
  const [plan, setPlan] = useState<SelectableHerokuPlan | null>(initialPlan);

  return (
    <FormDialog
      title={CONNECT_TITLES[mode]}
      subtitle={t("providers.heroku.readsTheServerSReadOnlyHerokuOAuth")}
      onClose={onClose}
      onSubmit={() => {
        if (!busy) onConnect(plan ? { plan } : {});
      }}
      submitLabel={CONNECT_SUBMIT_LABELS[mode]}
      isSubmitting={busy}
      error={error || undefined}
    >
      <Selector
        label={t("providers.heroku.planTier")}
        labelTooltip={t("providers.heroku.leaveEmptyToDetectTheHerokuPlanAutomatically")}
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
  const { t } = useTranslation("evidence-connectors");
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
      title={t("providers.heroku.editRuleParameters")}
      size="wide"
      submitLabel={t("providers.heroku.saveParameters")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={problem?.message}
      error={error || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (!problem && !busy) onSave(applyParameterDraft(parameters, draft, touched));
      }}
    >
      <FormSection title={t("providers.common.scope")} description={t("providers.heroku.optionalThresholdsAndAllowlistsStoredOnThisConnection")}>
      <TextArea
        label={t("providers.heroku.productionApps")}
        labelTooltip={t("providers.heroku.commaOrNewlineSeparatedHerokuAppNamesTreated")}
        value={draft.productionApps}
        onChange={(value) => setField("productionApps", value)}
        rows={2}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label={t("providers.heroku.allowedEmailDomains")}
        labelTooltip={t("providers.heroku.organisationDomainsAllowedForEnterpriseAndTeamMembers")}
        value={draft.allowedEmailDomains}
        onChange={(value) => setField("allowedEmailDomains", value)}
        rows={2}
        isOptional
        isDisabled={busy}
      />
      </FormSection>
      <FormSection title={t("providers.common.thresholds")}>
      <TextInput
        label={t("providers.heroku.leaverGraceDays")}
        labelTooltip={t("providers.heroku.daysAfterAnHREndDateBeforeRemaining")}
        type="text"
        inputMode="numeric"
        value={draft.leaverGraceDays}
        onChange={(value) => setField("leaverGraceDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "leaverGraceDays")}
      />
      <FieldPair>
      <TextInput
        label={t("providers.heroku.minTeamAdmins")}
        type="text"
        inputMode="numeric"
        value={draft.minTeamAdmins}
        onChange={(value) => setField("minTeamAdmins", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minTeamAdmins")}
      />
      <TextInput
        label={t("providers.heroku.maxTeamAdmins")}
        type="text"
        inputMode="numeric"
        value={draft.maxTeamAdmins}
        onChange={(value) => setField("maxTeamAdmins", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxTeamAdmins")}
      />
      </FieldPair>
      <FieldPair>
      <TextInput
        label={t("providers.heroku.minEnterpriseManagers")}
        type="text"
        inputMode="numeric"
        value={draft.minEnterpriseManagers}
        onChange={(value) => setField("minEnterpriseManagers", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minEnterpriseManagers")}
      />
      <TextInput
        label={t("providers.heroku.maxEnterpriseManagers")}
        type="text"
        inputMode="numeric"
        value={draft.maxEnterpriseManagers}
        onChange={(value) => setField("maxEnterpriseManagers", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxEnterpriseManagers")}
      />
      </FieldPair>
      <FieldPair>
      <TextInput
        label={t("providers.heroku.maxInvitationAgeDays")}
        type="text"
        inputMode="numeric"
        value={draft.maxPendingInvitationDays}
        onChange={(value) => setField("maxPendingInvitationDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxPendingInvitationDays")}
      />
      <TextInput
        label={t("providers.heroku.maxOAuthTokenAgeDays")}
        type="text"
        inputMode="numeric"
        value={draft.maxTokenAgeDays}
        onChange={(value) => setField("maxTokenAgeDays", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "maxTokenAgeDays")}
      />
      </FieldPair>
      <FieldPair>
      <TextInput
        label={t("providers.heroku.minArchiveRetentionMonths")}
        type="text"
        inputMode="numeric"
        value={draft.minArchiveMonths}
        onChange={(value) => setField("minArchiveMonths", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minArchiveMonths")}
      />
      <TextInput
        label={t("providers.heroku.minSNICertDaysRemaining")}
        type="text"
        inputMode="numeric"
        value={draft.minCertDaysRemaining}
        onChange={(value) => setField("minCertDaysRemaining", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minCertDaysRemaining")}
      />
      </FieldPair>
      <TextInput
        label={t("providers.heroku.minIPv4CIDRPrefixLength")}
        labelTooltip={t("providers.heroku.prefixLengthFrom0To32ForPrivate")}
        type="text"
        inputMode="numeric"
        value={draft.minIpv4PrefixLength}
        onChange={(value) => setField("minIpv4PrefixLength", value)}
        isOptional
        isDisabled={busy}
        status={fieldStatus(problem, "minIpv4PrefixLength")}
      />
      </FormSection>
      <FormSection title={t("providers.common.requirements")}>
      <CheckboxInput
        label={t("providers.heroku.requireOAuthTokenExpiry")}
        description={t("providers.heroku.failWhenAnyCallingAccountOAuthAuthorizationHas")}
        value={draft.requireTokenExpiry}
        onChange={(value) => setField("requireTokenExpiry", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label={t("providers.heroku.requireShieldPrivateSpace")}
        description={t("providers.heroku.requireProductionAppsToRunInAShield")}
        value={draft.requireShieldSpace}
        onChange={(value) => setField("requireShieldSpace", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label={t("providers.heroku.requireProductionPostgresHA")}
        description={t("providers.heroku.failWhenAProductionPostgresDatabaseRunsBelow")}
        value={draft.requireProductionHa}
        onChange={(value) => setField("requireProductionHa", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label={t("providers.heroku.failOnDeprecatedStacks")}
        description={t("providers.heroku.treatActiveAppsOnDeprecatedHerokuStacksAs")}
        value={draft.failOnDeprecatedStack}
        onChange={(value) => setField("failOnDeprecatedStack", value)}
        isDisabled={busy}
      />
      <CheckboxInput
        label={t("providers.heroku.failOnAddOnAllowlistExceptions")}
        description={t("providers.heroku.failWhenATeamRunsActiveAddOns")}
        value={draft.failOnAllowlistExceptions}
        onChange={(value) => setField("failOnAllowlistExceptions", value)}
        isDisabled={busy}
      />
      </FormSection>
    </FormDrawer>
  );
}
