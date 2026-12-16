import { useTranslation } from "react-i18next";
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
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const settings = settingsReply?.settings;
  const [awsAccountId, setAwsAccountId] = useState("");
  const [expectedChecks, setExpectedChecks] = useState<string[]>([]);
  const [expectedRegions, setExpectedRegions] = useState<string[]>([]);
  const [expectedServices, setExpectedServices] = useState<string[]>([]);
  const [initializedKey, setInitializedKey] = useState("");
  const [invalid, setInvalid] = useState<{ field: SettingsField; value?: string } | null>(null);
  const problem: FieldProblem<SettingsField> | null = invalid ? {
    field: invalid.field,
    message: invalid.field === "awsAccountId" ? t("prowler.editSettings.invalidAccount")
      : invalid.field === "expectedChecks" ? t("prowler.editSettings.invalidCheck", { id: invalid.value })
        : invalid.field === "expectedRegions" ? t("prowler.editSettings.invalidRegion", { region: invalid.value })
          : t("prowler.editSettings.invalidService", { service: invalid.value }),
  } : null;
  const [submitFailure, setSubmitFailure] = useState<{ error: unknown } | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!isOpen) {
      setInitializedKey("");
      setInvalid(null);
      setSubmitFailure(null);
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
      setInvalid(null);
      setSubmitFailure(null);
    } else if (settings.accountLocked || settings.configuredAwsConnectorAccountId) {
      setAwsAccountId(settings.expectedAccountId ?? settings.configuredAwsConnectorAccountId ?? "");
    }
    setInitializedKey(signature);
  }, [isOpen, settings, initializedKey]);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const serverError = useServerError(
    submitFailure ? prowlerRegisterErrorMessage(submitFailure.error, t("prowler.editSettings.saveFailed")) : "",
    problem,
  );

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
    [catalog?.checks, expectedChecks, t],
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
    setInvalid((current) => (current?.field === field ? null : current));
  }

  async function handleSubmit() {
    if (isSubmitting || !settings) return;
    const trimmedAccount = awsAccountId.trim();
    if (accountEditable && (trimmedAccount === "" || !validAwsAccountId(trimmedAccount))) {
      setInvalid({ field: "awsAccountId" });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedChecks = uniqueSorted(expectedChecks);
    const badCheck = normalizedChecks.find((entry) => !validProwlerCheckId(entry));
    if (badCheck) {
      setInvalid({
        field: "expectedChecks",
        value: badCheck,
      });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedRegions = uniqueSorted(expectedRegions);
    const documentedRegionSet = new Set<string>(DOCUMENTED_AWS_REGIONS);
    const badRegion = normalizedRegions.find((entry) => !documentedRegionSet.has(entry));
    if (badRegion) {
      setInvalid({
        field: "expectedRegions",
        value: badRegion,
      });
      setFocusInvalid((count) => count + 1);
      return;
    }

    const normalizedServices = uniqueSorted(expectedServices);
    const badService = normalizedServices.find((entry) => !validProwlerServiceName(entry));
    if (badService) {
      setInvalid({
        field: "expectedServices",
        value: badService,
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

    setInvalid(null);
    setSubmitFailure(null);
    serverError.submitted();

    try {
      const updated = await onSave(payload);
      toast.done(t("prowler.editSettings.saved"));
      onSaved(updated);
    } catch (failure) {
      setSubmitFailure({ error: failure });
    }
  }

  const disabledReason = settingsLoading
    ? t("prowler.editSettings.loading")
    : !settings
      ? t("prowler.editSettings.loadBeforeSaving")
      : undefined;

  const accountDescription = accountLocked
    ? t("prowler.editSettings.accountLocked")
    : accountManagedByConnector
      ? t("prowler.editSettings.managed")
      : t("prowler.editSettings.accountHint");

  return (
    <FormDrawer
      title={t("prowler.importSettings")}
      subtitle={t("prowler.editSettings.subtitle")}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("prowler.editSettings.save")}
      isSubmitting={isSubmitting}
      isDirty={isDirty}
      isSubmitDisabled={!settingsLoading && Boolean(settings) && !isDirty}
      disabledReason={disabledReason}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {settingsLoading && !settings ? (
        <RegionSkeleton label={t("prowler.editSettings.loadingSettings")} rows={4} />
      ) : !settings ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title={t("prowler.editSettings.loadFailed")}
          description={prowlerRegisterErrorMessage(settingsError, t("prowler.editSettings.retry"))}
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
              title={t("prowler.editSettings.catalogUnavailable")}
              description={t("prowler.editSettings.catalogRetry")}
              onRetry={onRetryCatalog}
            />
          )}

          <TextInput
            label={t("prowler.editSettings.accountId")}
            description={accountDescription}
            placeholder={t("prowler.editSettings.exampleId")}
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
                setInvalid((current) => current ?? {
                  field: "awsAccountId",
                });
              }
            }}
          />

          <MultiSelector
            label={t("prowler.expectedChecks")}
            description={t("prowler.editSettings.checksHint")}
            placeholder={t("prowler.editSettings.selectChecks")}
            searchPlaceholder={t("prowler.editSettings.searchChecks")}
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
            label={t("prowler.expectedRegions")}
            description={t("prowler.editSettings.regionsHint")}
            placeholder={t("prowler.editSettings.selectRegions")}
            searchPlaceholder={t("prowler.editSettings.searchRegions")}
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
            label={t("prowler.expectedServices")}
            description={t("prowler.editSettings.servicesHint")}
            placeholder={t("prowler.editSettings.selectServices")}
            searchPlaceholder={t("prowler.editSettings.searchServices")}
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
