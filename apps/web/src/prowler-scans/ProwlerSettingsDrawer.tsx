import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import { PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { buildProwlerCheckOptionGroups, formatAwsServiceName } from "./checkLabels";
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

  const { options: checkOptions, displayById: checkDisplayById } = useMemo(
    () => buildProwlerCheckOptionGroups(catalog?.checks ?? [], expectedChecks),
    [catalog?.checks, expectedChecks],
  );

  const regionOptions = useMemo(() => {
    const all = new Set<string>(DOCUMENTED_AWS_REGIONS);
    for (const region of expectedRegions) all.add(region);
    return [...all].sort().map((value) => ({ value, label: value }));
  }, [expectedRegions]);

  const serviceOptions = useMemo(() => {
    const all = new Set<string>(catalog?.services ?? []);
    for (const service of expectedServices) all.add(service);
    return [...all]
      .map((value) => ({ value, label: formatAwsServiceName(value) }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [catalog?.services, expectedServices]);

  function clearField(field: SettingsField) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  async function handleSubmit() {
    if (isSubmitting || !settings) return;
    const trimmedAccount = awsAccountId.trim();
    if (accountEditable && (trimmedAccount === "" || !validAwsAccountId(trimmedAccount))) {
      setProblem({ field: "awsAccountId", message: "Enter a 12-digit AWS account ID." });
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
      ...(accountEditable ? { awsAccountId: trimmedAccount } : {}),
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
      ? "Managed by the workspace's AWS connector."
      : "12-digit AWS account ID. Locks after the first scan is imported.";

  return (
    <FormDrawer
      title="Import settings"
      subtitle="AWS account and expected scope checked on each imported scan."
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save settings"
      isSubmitting={isSubmitting}
      isDirty={isDirty}
      isSubmitDisabled={!settingsLoading && Boolean(settings) && !isDirty}
      disabledReason={disabledReason}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {settingsLoading && !settings ? (
        <RegionSkeleton label="Loading import settings" rows={4} />
      ) : !settings ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title="Could not load import settings"
          description={prowlerRegisterErrorMessage(settingsError, "Retry loading workspace Prowler import settings.")}
          onRetry={onRetrySettings}
        />
      ) : (
        <>
          {Boolean(catalogError) && (
            <PageFailure
              kind="refresh"
              headingLevel={3}
              accessibilityLevel={2}
              announcement="status"
              title="Check catalog unavailable"
              description="You can still edit your account, regions and existing scope entries, or retry loading catalog suggestions."
              onRetry={onRetryCatalog}
            />
          )}

          <TextInput
            label="AWS account ID"
            description={accountDescription}
            placeholder="e.g. 123456789012"
            inputMode="numeric"
            value={accountEditable ? awsAccountId : (settings.expectedAccountId ?? settings.configuredAwsConnectorAccountId ?? "")}
            isRequired={accountEditable}
            isDisabled={isSubmitting || !accountEditable}
            status={fieldStatus(problem, "awsAccountId")}
            onChange={(value) => {
              setAwsAccountId(value);
              clearField("awsAccountId");
              serverError.edited();
            }}
            onBlur={() => {
              const trimmed = awsAccountId.trim();
              if (accountEditable && (trimmed === "" || !validAwsAccountId(trimmed))) {
                setProblem((current) => current ?? {
                  field: "awsAccountId",
                  message: "Enter a 12-digit AWS account ID.",
                });
              }
            }}
          />

          <MultiSelector
            label="Expected checks"
            description="Checks required in every scan; missing checks are marked not assessed. Leave blank to assess whatever checks the scan includes."
            placeholder="Select expected checks"
            searchPlaceholder="Search by title or check ID"
            options={checkOptions}
            renderOption={(option) => {
              const info = checkDisplayById.get(option.value);
              if (!info) return <Text>{option.label ?? option.value}</Text>;
              return (
                <TightStack>
                  <Text>{info.title}</Text>
                  <Text type="supporting" color="secondary">{info.detail}</Text>
                </TightStack>
              );
            }}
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
            description="Regions required for regional checks. Leave blank to accept the regions in the scan."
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
            description="Services required in every scan. Leave blank to accept the services in the scan."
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
