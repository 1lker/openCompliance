import type { TFunction } from "i18next";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { SelectorOption } from "@astryxdesign/core/Selector";
import { useQuery, type QueryKey } from "@tanstack/react-query";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  listAssignmentMembers,
  type AssignmentRole,
  type ListAssignmentMembersQuery,
} from "../assignment-members/transport";
import { ControlScopeError, listControls, type Control } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { distinctContactEmail } from "../people/personRecord";
import { listScopeEntries, type ScopeEntry } from "../program-scope/transport";
import { listRisks, type Risk } from "../risk-register/transport";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure, TightStack } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { listVendors, type Vendor } from "../vendors/transport";
import { DPIA_APPROVAL_REQUIRES } from "../workspace-session/capabilities";

/** A linked record option shown by title even before its register page loads. */
export interface LinkedRecordOption {
  id: string;
  label: string;
  description?: string;
}

export interface LinkFieldStatus {
  type: "error";
  message: string;
}

interface LinkPickerPage<T> {
  items: readonly T[];
  nextBefore: string | null;
}

/** Session-scoped query keys for read-only linked-record pickers used by processing activity forms. */
export const processingActivityLinkKeys = {
  vendors: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access), "link-choices", "vendors"] as const,
  controls: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access), "link-choices", "controls"] as const,
  scopeEntries: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access), "link-choices", "scope-entries"] as const,
  risks: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access), "link-choices", "risks"] as const,
  dpiaApprovers: (access: WorkspaceAccess) => ["processing-activities", ...sessionScopeKey(access), "link-choices", "dpia-approvers"] as const,
};

async function loadAllPages<T>(
  fetchPage: (before: string | null, signal: AbortSignal) => Promise<LinkPickerPage<T>>,
  signal: AbortSignal,
): Promise<T[]> {
  const all: T[] = [];
  const seenCursors = new Set<string>();
  let before: string | null = null;
  for (;;) {
    const page = await fetchPage(before, withRequestTimeout(signal));
    all.push(...page.items);
    if (!page.nextBefore || seenCursors.has(page.nextBefore)) break;
    seenCursors.add(page.nextBefore);
    before = page.nextBefore;
  }
  return all;
}

const [DPIA_APPROVER_CAPABILITY, DPIA_APPROVER_REACH] = DPIA_APPROVAL_REQUIRES.split(":") as [
  NonNullable<ListAssignmentMembersQuery["capability"]>,
  NonNullable<ListAssignmentMembersQuery["reach"]>,
];

type DpiaApprover = { memberId: string; displayName?: string; email?: string };

async function loadAllDpiaApprovers(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<DpiaApprover[]> {
  const byId = new Map<string, DpiaApprover>();
  const seenCursors = new Set<string>();
  let after: string | undefined;
  for (;;) {
    const page = await listAssignmentMembers(
      {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        role: "operator",
        capability: DPIA_APPROVER_CAPABILITY,
        reach: DPIA_APPROVER_REACH,
        ...(after ? { after } : {}),
      },
      withRequestTimeout(signal),
    );
    if (!sameMemberScope(page.access, access)) {
      throw new ControlScopeError();
    }
    const members = new Map((page.members ?? []).map((member) => [member.memberId, member]));
    for (const memberId of page.memberIds) {
      if (byId.has(memberId)) continue;
      const member = members.get(memberId);
      byId.set(memberId, {
        memberId,
        displayName: member?.displayName,
        email: distinctContactEmail(member?.displayName, member?.contactEmail),
      });
    }
    if (!page.nextAfter || seenCursors.has(page.nextAfter)) break;
    seenCursors.add(page.nextAfter);
    after = page.nextAfter;
  }
  return [...byId.values()];
}

function mergeOptions(
  known: readonly LinkedRecordOption[] | undefined,
  loaded: readonly LinkedRecordOption[],
): Array<{ value: string; label: string; description?: string }> {
  const byId = new Map<string, { value: string; label: string; description?: string }>();
  for (const item of loaded) {
    byId.set(item.id, { value: item.id, label: item.label, description: item.description });
  }
  for (const item of known ?? []) {
    if (!byId.has(item.id)) {
      byId.set(item.id, { value: item.id, label: item.label, description: item.description });
    }
  }
  return [...byId.values()];
}

function MultiRecordLinkField<T>({
  queryKey,
  fetchPage,
  toOption,
  label,
  resource,
  description,
  placeholder,
  emptyPlaceholder,
  searchPlaceholder,
  value,
  onChange,
  knownRecords,
  onAuthFailure,
  enabled = true,
  isOptional = true,
  isDisabled = false,
  status,
}: {
  queryKey: QueryKey;
  fetchPage: (before: string | null, signal: AbortSignal) => Promise<LinkPickerPage<T>>;
  toOption: (item: T, t: TFunction<"privacy">) => LinkedRecordOption;
  label: string;
  resource: "vendors" | "controls" | "scope" | "risks";
  description?: string;
  placeholder: string;
  emptyPlaceholder: string;
  searchPlaceholder: string;
  value: string[];
  onChange: (ids: string[]) => void;
  knownRecords?: readonly LinkedRecordOption[];
  onAuthFailure: (error?: ApiError) => void;
  enabled?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: LinkFieldStatus;
}) {
  const { t } = useTranslation("privacy");
  const { withdrawn: outOfScope, readByHand } = useScopeWithdrawal({
    queryKey,
    scope: JSON.stringify(queryKey),
    onWithdraw: (failure) => {
      if (!isAuthError(failure)) onAuthFailure(failure instanceof ApiError ? failure : undefined);
    },
  });

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAllPages(fetchPage, signal),
    enabled: enabled && !outOfScope,
  });

  const loadedOptions = useMemo(
    () => (outOfScope ? [] : (query.data ?? []).map((item) => toOption(item, t))),
    [outOfScope, query.data, toOption, t],
  );
  const options = useMemo(
    () => (outOfScope ? [] : mergeOptions(knownRecords, loadedOptions)),
    [knownRecords, loadedOptions, outOfScope],
  );

  if (outOfScope) {
    return (
      <PageFailure
        kind="denied"
        announcement="status"
        title={t(`processing.links.${resource}.denied`)}
        description={t("processing.reloadHint")}
      />
    );
  }

  const loadError = query.isError;
  const loading = enabled && !query.data && !query.isError;
  const nothingToPick = !loading && options.length === 0 && value.length === 0;

  return (
    <TightStack>
      {loadError && (
        <PageFailure
          kind="load"
          title={t(`processing.links.${resource}.failed`)}
          action={(
            <Button
              label={t("actions.retry")}
              aria-label={t(`processing.links.${resource}.retry`)}
              variant="secondary"
              isLoading={query.isFetching}
              isDisabled={isDisabled}
              onClick={() => readByHand(query.refetch)}
            />
          )}
        />
      )}
      <MultiSelector
        label={label}
        labelTooltip={description}
        placeholder={loading ? t(`processing.links.${resource}.loading`) : nothingToPick ? emptyPlaceholder : placeholder}
        options={options}
        renderOption={(option) => (
          <SelectorOption label={option.label ?? option.value} description={option.description} />
        )}
        value={value}
        onChange={onChange}
        triggerDisplay="labels"
        hasSearch
        searchPlaceholder={searchPlaceholder}
        hasClear
        isOptional={isOptional}
        isLoading={loading}
        isDisabled={isDisabled || nothingToPick}
        status={status}
      />
    </TightStack>
  );
}

export interface SharedLinkPickerProps {
  access: WorkspaceAccess;
  value: string[];
  onChange: (ids: string[]) => void;
  knownRecords?: readonly LinkedRecordOption[];
  onAuthFailure: (error?: ApiError) => void;
  enabled?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: LinkFieldStatus;
}

function vendorOption(vendor: Vendor, t: TFunction<"privacy">): LinkedRecordOption {
  const details = [
    vendor.processingRole && vendor.processingRole !== "none" ? t(`processing.roles.${vendor.processingRole}`) : undefined,
    vendor.country || undefined,
  ].filter(Boolean);
  return {
    id: vendor.id,
    label: vendor.name,
    description: details.length > 0 ? details.join(" · ") : undefined,
  };
}

/** Read-only picker linking processors to existing vendor records. */
export function ProcessorVendorsPicker({
  access,
  value,
  onChange,
  knownRecords,
  onAuthFailure,
  enabled = true,
  isOptional = true,
  isDisabled = false,
  status,
}: SharedLinkPickerProps) {
  const { t } = useTranslation("privacy");
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.vendors(access)}
      fetchPage={async (before, signal) => {
        const page = await listVendors({ view: "all", search: "" }, before, signal);
        return { items: page.vendors, nextBefore: page.nextBefore };
      }}
      toOption={vendorOption}
      label={t("processing.processors")}
      resource="vendors"
      description={t("processing.processorsHint")}
      placeholder={t("processing.chooseVendors")}
      emptyPlaceholder={t("processing.noVendors")}
      searchPlaceholder={t("processing.searchVendors")}
      value={value}
      onChange={onChange}
      knownRecords={knownRecords}
      onAuthFailure={onAuthFailure}
      enabled={enabled}
      isOptional={isOptional}
      isDisabled={isDisabled}
      status={status}
    />
  );
}

function controlOption(control: Control): LinkedRecordOption {
  return {
    id: control.id,
    label: control.title,
    description: control.externalCode ?? undefined,
  };
}

/** Read-only picker linking technical and organizational security measures to existing controls. */
export function SecurityMeasureControlsPicker({
  access,
  value,
  onChange,
  knownRecords,
  onAuthFailure,
  enabled = true,
  isOptional = true,
  isDisabled = false,
  status,
}: SharedLinkPickerProps) {
  const { t } = useTranslation("privacy");
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.controls(access)}
      fetchPage={async (before, signal) => {
        const page = await listControls(access, before, signal);
        return { items: page.controls, nextBefore: page.nextBefore };
      }}
      toOption={controlOption}
      label={t("processing.securityMeasures")}
      resource="controls"
      description={t("processing.controlsHint")}
      placeholder={t("processing.chooseControls")}
      emptyPlaceholder={t("processing.noControls")}
      searchPlaceholder={t("processing.searchControls")}
      value={value}
      onChange={onChange}
      knownRecords={knownRecords}
      onAuthFailure={onAuthFailure}
      enabled={enabled}
      isOptional={isOptional}
      isDisabled={isDisabled}
      status={status}
    />
  );
}

function scopeOption(entry: ScopeEntry, t: TFunction<"privacy">): LinkedRecordOption {
  return {
    id: entry.id,
    label: entry.name,
    description: t(`processing.scope.${entry.kind}`),
  };
}

/** Read-only picker linking systems and environments to existing program scope entries. */
export function SystemScopePicker({
  access,
  value,
  onChange,
  knownRecords,
  onAuthFailure,
  enabled = true,
  isOptional = true,
  isDisabled = false,
  status,
}: SharedLinkPickerProps) {
  const { t } = useTranslation("privacy");
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.scopeEntries(access)}
      fetchPage={(before, signal) => listScopeEntries(access, before, signal)}
      toOption={scopeOption}
      label={t("processing.systems")}
      resource="scope"
      description={t("processing.systemsHint")}
      placeholder={t("processing.chooseSystems")}
      emptyPlaceholder={t("processing.noScopeEntries")}
      searchPlaceholder={t("processing.searchScope")}
      value={value}
      onChange={onChange}
      knownRecords={knownRecords}
      onAuthFailure={onAuthFailure}
      enabled={enabled}
      isOptional={isOptional}
      isDisabled={isDisabled}
      status={status}
    />
  );
}

function riskOption(risk: Risk, t: TFunction<"privacy">): LinkedRecordOption {
  const details = risk.suggested ? [t("processing.draftRisk")] : [
    risk.likelihood ? t("processing.likelihood", { level: t(`processing.level.${risk.likelihood}`) }) : undefined,
    risk.impact ? t("processing.impact", { level: t(`processing.level.${risk.impact}`) }) : undefined,
  ].filter(Boolean);
  return {
    id: risk.id,
    label: risk.title,
    description: details.length > 0 ? details.join(" · ") : undefined,
  };
}

/** Read-only picker linking DPIA risks to existing risk register entries. */
export function DpiaRisksPicker({
  access,
  value,
  onChange,
  knownRecords,
  onAuthFailure,
  enabled = true,
  isOptional = true,
  isDisabled = false,
  status,
}: SharedLinkPickerProps) {
  const { t } = useTranslation("privacy");
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.risks(access)}
      fetchPage={(before, signal) => listRisks(access, before, signal)}
      toOption={riskOption}
      label={t("processing.linkedRisks")}
      resource="risks"
      description={t("processing.risksHint")}
      placeholder={t("processing.chooseRisks")}
      emptyPlaceholder={t("processing.noRisks")}
      searchPlaceholder={t("processing.searchRisks")}
      value={value}
      onChange={onChange}
      knownRecords={knownRecords}
      onAuthFailure={onAuthFailure}
      enabled={enabled}
      isOptional={isOptional}
      isDisabled={isDisabled}
      status={status}
    />
  );
}

/** Shared person picker wrapper for processing activity owners and DPIA approvers. */
export function ActivityPersonPicker({
  access,
  role = "operator",
  label,
  description,
  placeholder,
  value,
  onChange,
  onAuthFailure,
  onReturnedIdsChange,
  knownPeople,
  isRequired = false,
  isOptional = false,
  isDisabled = false,
  status,
}: {
  access: WorkspaceAccess;
  role?: AssignmentRole;
  label: string;
  description?: string;
  placeholder?: string;
  value: string;
  onChange: (memberId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
  knownPeople?: readonly PersonRecord[];
  isRequired?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: LinkFieldStatus;
}) {
  const { t } = useTranslation("privacy");
  return (
    <PersonPicker
      access={access}
      role={role}
      label={label}
      labelTooltip={description}
      placeholder={placeholder ?? t("actions.searchByName")}
      value={value}
      onChange={onChange}
      onAuthFailure={onAuthFailure}
      onReturnedIdsChange={onReturnedIdsChange}
      knownPeople={knownPeople}
      isRequired={isRequired}
      isOptional={isOptional}
      isDisabled={isDisabled}
      status={status}
    />
  );
}

export interface DpiaApproversState {
  ready: boolean;
  hasOtherOperators: boolean;
  options: readonly PickerPerson[];
  loading: boolean;
  isError: boolean;
  isFetching: boolean;
  outOfScope: boolean;
  refetch: () => void;
}

/**
 * Loads all active workspace members eligible to approve DPIAs, disabling the signed-in member
 * and reporting whether another eligible DPIA approver exists in the workspace.
 */
export function useDpiaApprovers(
  access: WorkspaceAccess,
  enabled: boolean,
  onAuthFailure: (error?: ApiError) => void,
): DpiaApproversState {
  const { t } = useTranslation("privacy");
  const queryKey = processingActivityLinkKeys.dpiaApprovers(access);
  const { withdrawn: outOfScope, readByHand } = useScopeWithdrawal({
    queryKey,
    scope: JSON.stringify(queryKey),
    onWithdraw: (failure) => {
      if (!isAuthError(failure)) onAuthFailure(failure instanceof ApiError ? failure : undefined);
    },
  });

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAllDpiaApprovers(access, signal),
    enabled: enabled && !outOfScope,
  });

  const options = useMemo<PickerPerson[]>(
    () => outOfScope ? [] : (query.data ?? []).map(({ memberId, displayName, email }) => ({
      memberId,
      displayName: displayName ?? t("processing.unknownMember"),
      detail: [t("processing.operator"), email].filter(Boolean).join(" · "),
      disabledReason: memberId === access.memberId ? t("processing.cannotApprove") : undefined,
    })),
    [outOfScope, query.data, access.memberId, t],
  );

  const ready = !outOfScope && query.data !== undefined && !query.isError;
  const hasOtherOperators = ready && options.some((person) => person.memberId !== access.memberId);
  const loading = enabled && !query.data && !query.isError;

  return {
    options,
    ready,
    hasOtherOperators,
    loading,
    isError: query.isError,
    isFetching: query.isFetching,
    outOfScope,
    refetch: () => readByHand(query.refetch),
  };
}

/**
 * Independent DPIA approver picker backed by `PersonPicker` in `ListSource` mode.
 * Renders the eligible DPIA approvers loaded by `useDpiaApprovers`, disabling the signed-in member
 * so they cannot select themselves.
 */
export function DpiaApproverPicker({
  approvers,
  label,
  description,
  placeholder,
  value,
  onChange,
  knownPeople,
  isRequired = false,
  isOptional = false,
  isDisabled = false,
  status,
}: {
  approvers: DpiaApproversState;
  label?: string;
  description?: string;
  placeholder?: string;
  value: string;
  onChange: (memberId: string) => void;
  knownPeople?: readonly PersonRecord[];
  isRequired?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: LinkFieldStatus;
}) {
  const { t } = useTranslation("privacy");
  if (approvers.outOfScope) {
    return (
      <PageFailure
        kind="denied"
        announcement="status"
        title={t("processing.operatorsUnverified")}
        description={t("processing.operatorsReloadHint")}
      />
    );
  }

  return (
    <TightStack>
      {approvers.isError && (
        <PageFailure
          kind="load"
          title={t("processing.operatorsFailed")}
          action={(
            <Button
              label={t("actions.retry")}
              aria-label={t("processing.retryOperators")}
              variant="secondary"
              isLoading={approvers.isFetching}
              isDisabled={isDisabled}
              onClick={approvers.refetch}
            />
          )}
        />
      )}
      <PersonPicker
        people={approvers.options}
        label={label ?? t("processing.approver")}
        labelTooltip={description}
        placeholder={approvers.loading ? t("processing.loadingOperators") : placeholder ?? t("actions.searchByName")}
        value={value}
        onChange={onChange}
        knownPeople={knownPeople}
        isRequired={isRequired}
        isOptional={isOptional}
        // A list opened before the people arrive stays closed, and a search in it finds nobody.
        isDisabled={isDisabled || approvers.loading}
        status={status}
      />
    </TightStack>
  );
}
