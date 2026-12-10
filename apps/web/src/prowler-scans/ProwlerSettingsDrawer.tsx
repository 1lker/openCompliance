import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  DOCUMENTED_AWS_REGIONS,
  prowlerRegisterErrorMessage,
  validAwsAccountId,
  validProwlerCheckId,
  validProwlerServiceName,
  type ProwlerCatalogReply,
  type ProwlerSettingsReply,
  type UpdateProwlerImportSettingsRequest,
} from "./prowlerRegisterTransport";

type SettingsField = "awsAccountId" | "expectedChecks" | "expectedRegions" | "expectedServices";

function focusFirstInvalid(form: HTMLFormElement | null) {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values.map((entry) => entry.trim()).filter((entry) => entry.length > 0))].sort();
}

function arraysEqual(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  return left.every((value, index) => value === right[index]);
}

export type ProwlerSettingsDrawerProps = {
  isOpen: boolean;
  isSubmitting: boolean;
  settingsReply?: ProwlerSettingsReply;
  settingsLoading: boolean;
  settingsError: unknown;
  catalog?: ProwlerCatalogReply;
  catalogLoading: boolean;
  catalogError: unknown;
  onRetrySettings: () => void;
  onRetryCatalog: () => void;
  onClose: () => void;
  onSave: (input: UpdateProwlerImportSettingsRequest) => Promise<ProwlerSettingsReply>;
  onSaved: (reply: ProwlerSettingsReply) => void;
};

/**
 * Form drawer for editing workspace Prowler import settings (`PUT /api/prowler-imports/settings`).
 * Follows DESIGN.md 1.6 (`FormDrawer`) and respects AWS connector and post-import account locks.
 */
export function ProwlerSettingsDrawer({
  isOpen,
  isSubmitting,
  settingsReply,
  settingsLoading,
  settingsError,
  catalog,
  catalogLoading,
  catalogError,
  onRetrySettings,
  onRetryCatalog,
  onClose,
  onSave,
  onSaved,
}: ProwlerSettingsDrawerProps) {
  const toast = useActionToast();
  const settings = settingsReply?.settings;
  const [awsAccountId, setAwsAccountId] = useState("");
  const [expectedChecks, setExpectedChecks] = useState<string[]>([]);
  const [expectedRegions, setExpectedRegions] = useState<string[]>([]);
  const [expectedServices, setExpectedServices] = useState<string[]>([]);
  const [initializedKey, setInitializedKey] = useState("");
  const [problem, setProblem] = useState<FieldProblem<SettingsField> | null>(null);
  const [submitError, setSubmitError] = useState("");
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!isOpen) {
      setInitializedKey("");
      setProblem(null);
      setSubmitError("");
      return;
    }
    if (!settings) return;
    const signature = JSON.stringify([
      settings.declaredAccountId,
      settings.expectedAccountId,
      settings.accountLocked,
      settings.configuredAwsConnectorAccountId,
      settings.expectedChecks,
      settings.expectedRegions,
      settings.expectedServices,
      settings.updatedAt,
    ]);
    if (initializedKey === signature) return;
    const isInitialOpen = initializedKey === "";
    if (isInitialOpen) {
      setAwsAccountId(settings.declaredAccountId ?? settings.expectedAccountId ?? "");
      setExpectedChecks([...settings.expectedChecks]);
      setExpectedRegions([...settings.expectedRegions]);
      setExpectedServices([...settings.expectedServices]);
      setProblem(null);
      setSubmitError("");
    } else if (settings.accountLocked || settings.configuredAwsConnectorAccountId) {
      setAwsAccountId(settings.expectedAccountId ?? settings.configuredAwsConnectorAccountId ?? "");
    }
    setInitializedKey(signature);
  }, [isOpen, settings, initializedKey]);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const serverError = useServerError(submitError, problem);

  const accountManagedByConnector = Boolean(settings?.configuredAwsConnectorAccountId);
  const accountLocked = Boolean(settings?.accountLocked);
  const accountEditable = Boolean(settings) && !accountLocked && !accountManagedByConnector;

  const initialAccount = settings ? (settings.declaredAccountId ?? settings.expectedAccountId ?? "") : "";
  const isDirty = Boolean(
    settings && (
      (accountEditable && awsAccountId.trim() !== initialAccount)
      || !arraysEqual(uniqueSorted(expectedChecks), uniqueSorted(settings.expectedChecks))
      || !arraysEqual(uniqueSorted(expectedRegions), uniqueSorted(settings.expectedRegions))
      || !arraysEqual(uniqueSorted(expectedServices), uniqueSorted(settings.expectedServices))
    ),
  );

  const checkOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const check of catalog?.checks ?? []) {
      const controlSummary = check.matchedControls.length > 0
        ? ` · ${check.matchedControls.length} ${check.matchedControls.length === 1 ? "control" : "controls"}`
        : "";
      map.set(check.prowlerCheckId, `${check.prowlerCheckId} (${check.service} · ${check.scopeKind}${controlSummary})`);
    }
    for (const checkId of expectedChecks) {
      if (!map.has(checkId)) map.set(checkId, checkId);
    }
    return [...map.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([value, label]) => ({ value, label }));
  }, [catalog?.checks, expectedChecks]);

  const regionOptions = useMemo(() => {
    const all = new Set<string>(DOCUMENTED_AWS_REGIONS);
    for (const region of expectedRegions) all.add(region);
    return [...all].sort().map((value) => ({ value, label: value }));
  }, [expectedRegions]);

  const serviceOptions = useMemo(() => {
    const all = new Set<string>(catalog?.services ?? []);
    for (const service of expectedServices) all.add(service);
    return [...all].sort().map((value) => ({ value, label: value }));
  }, [catalog?.services, expectedServices]);

  function clearField(field: SettingsField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  async function handleSubmit() {
    if (isSubmitting || !settings) return;
    const trimmedAccount = awsAccountId.trim();
    if (accountEditable && trimmedAccount !== "" && !validAwsAccountId(trimmedAccount)) {
      setProblem({ field: "awsAccountId", message: "Enter a 12-digit AWS account ID, or leave blank." });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedChecks = uniqueSorted(expectedChecks);
    const badCheck = normalizedChecks.find((entry) => !validProwlerCheckId(entry));
    if (badCheck) {
      setProblem({
        field: "expectedChecks",
        message: `"${badCheck}" is not a valid Prowler check ID (lowercase letters, digits and underscores).`,
      });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedRegions = uniqueSorted(expectedRegions);
    const documentedRegionSet = new Set<string>(DOCUMENTED_AWS_REGIONS);
    const badRegion = normalizedRegions.find((entry) => !documentedRegionSet.has(entry));
    if (badRegion) {
      setProblem({
        field: "expectedRegions",
        message: `"${badRegion}" is not a documented AWS region.`,
      });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedServices = uniqueSorted(expectedServices);
    const badService = normalizedServices.find((entry) => !validProwlerServiceName(entry));
    if (badService) {
      setProblem({
        field: "expectedServices",
        message: `"${badService}" is not a valid AWS service name.`,
      });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const payload: UpdateProwlerImportSettingsRequest = {
      ...(accountEditable ? { awsAccountId: trimmedAccount === "" ? null : trimmedAccount } : {}),
      expectedChecks: normalizedChecks,
      expectedRegions: normalizedRegions,
      expectedServices: normalizedServices,
    };

    setProblem(null);
    setSubmitError("");
    serverError.submitted();

    try {
      const updated = await onSave(payload);
      toast.done("Import settings saved");
      onSaved(updated);
    } catch (failure) {
      setSubmitError(prowlerRegisterErrorMessage(failure, "Could not save Prowler import settings. Try again."));
    }
  }

  const disabledReason = settingsLoading
    ? "Loading Prowler import settings."
    : !settings
      ? "Load the current settings before saving changes."
      : undefined;

  const accountDescription = accountLocked
    ? "Locked to the AWS account of imported scans."
    : accountManagedByConnector
      ? "Managed by the workspace's configured AWS connector."
      : "12-digit AWS account ID. Locks automatically after the first scan is imported.";

  return (
    <FormDrawer
      title="Import settings"
      subtitle="Expected AWS account and scope evaluated on every imported Prowler scan."
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save settings"
      isSubmitting={isSubmitting}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {settingsLoading && !settings ? (
        <RegionSkeleton label="Loading import settings" rows={4} />
      ) : !settings ? (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3} accessibilityLevel={2}>Could not load import settings</Heading>}
          description={prowlerRegisterErrorMessage(settingsError, "Retry loading workspace Prowler import settings.")}
          endContent={
            <Button
              type="button"
              label="Retry"
              variant="secondary"
              onClick={onRetrySettings}
            />
          }
        />
      ) : (
        <>
          {Boolean(catalogError) && (
            <Banner
              status="warning"
              title={<Heading level={3} accessibilityLevel={2}>Check catalog unavailable</Heading>}
              description="You can still edit your account, regions and existing scope entries, or retry loading catalog suggestions."
              endContent={
                <Button
                  type="button"
                  label="Retry"
                  variant="secondary"
                  onClick={onRetryCatalog}
                />
              }
            />
          )}

          <TextInput
            label="AWS account ID"
            description={accountDescription}
            placeholder="123456789012"
            inputMode="numeric"
            value={accountEditable ? awsAccountId : (settings.expectedAccountId ?? settings.configuredAwsConnectorAccountId ?? "")}
            isOptional={accountEditable}
            isDisabled={isSubmitting || !accountEditable}
            status={fieldStatus(problem, "awsAccountId")}
            onChange={(value) => {
              setAwsAccountId(value);
              clearField("awsAccountId");
              serverError.edited();
            }}
            onBlur={() => {
              const trimmed = awsAccountId.trim();
              if (accountEditable && trimmed !== "" && !validAwsAccountId(trimmed)) {
                setProblem((current) => current ?? {
                  field: "awsAccountId",
                  message: "Enter a 12-digit AWS account ID, or leave blank.",
                });
              }
            }}
          />

          <MultiSelector
            label="Expected checks"
            description="Prowler checks expected in every scan. Missing expected checks are recorded as not assessed."
            placeholder="Select expected checks"
            searchPlaceholder="Search or enter a check ID"
            options={checkOptions}
            value={expectedChecks}
            triggerDisplay="count"
            hasSearch
            hasCreate
            hasClear
            isOptional
            isLoading={catalogLoading}
            isDisabled={isSubmitting}
            status={fieldStatus(problem, "expectedChecks")}
            onChange={(next) => {
              setExpectedChecks(next);
              clearField("expectedChecks");
              serverError.edited();
            }}
          />

          <MultiSelector
            label="Expected regions"
            description="AWS regions expected for regional checks in every scan."
            placeholder="Select expected AWS regions"
            searchPlaceholder="Search AWS regions"
            options={regionOptions}
            value={expectedRegions}
            triggerDisplay="count"
            hasSearch
            hasClear
            isOptional
            isDisabled={isSubmitting}
            status={fieldStatus(problem, "expectedRegions")}
            onChange={(next) => {
              setExpectedRegions(next);
              clearField("expectedRegions");
              serverError.edited();
            }}
          />

          <MultiSelector
            label="Expected services"
            description="AWS services expected to report findings in every scan."
            placeholder="Select expected AWS services"
            searchPlaceholder="Search or enter a service name"
            options={serviceOptions}
            value={expectedServices}
            triggerDisplay="count"
            hasSearch
            hasCreate
            hasClear
            isOptional
            isLoading={catalogLoading}
            isDisabled={isSubmitting}
            status={fieldStatus(problem, "expectedServices")}
            onChange={(next) => {
              setExpectedServices(next);
              clearField("expectedServices");
              serverError.edited();
            }}
          />
        </>
      )}
    </FormDrawer>
  );
}
