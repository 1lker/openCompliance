import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { SelectorOption } from "@astryxdesign/core/Selector";
import { useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listAssignmentMembers, type AssignmentRole } from "../assignment-members/transport";
import { ControlScopeError, listControls, type Control } from "../controls/transport";
import { listScopeEntries, scopeKinds, type ScopeEntry } from "../program-scope/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { listRisks, riskLevels, type Risk } from "../risk-register/transport";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure, TightStack } from "../ui/layout";
import { UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { listVendors, processingRoleLabels, type Vendor } from "../vendors/transport";
import { roleLabels } from "../workspace-nav";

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

async function loadAllActiveOperators(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<PickerPerson[]> {
  const byId = new Map<string, PickerPerson>();
  const seenCursors = new Set<string>();
  let after: string | undefined;
  for (;;) {
    const page = await listAssignmentMembers(
      {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        role: "operator",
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
      const detail = [roleLabels.operator, member?.contactEmail].filter(Boolean).join(" · ") || undefined;
      byId.set(memberId, {
        memberId,
        displayName: member ? member.displayName : UNKNOWN_MEMBER_LABEL,
        detail,
        disabledReason: memberId === access.memberId ? "Cannot approve your own submission" : undefined,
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
  noun,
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
  toOption: (item: T) => LinkedRecordOption;
  label: string;
  noun: string;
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
  const queryClient = useQueryClient();
  const keyHash = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    setUnavailable(false);
  }, [keyHash]);

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAllPages(fetchPage, signal),
    enabled: enabled && !unavailable,
  });

  const failure = query.error;
  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    if (!isAuthError(failure)) onAuthFailureRef.current(failure instanceof ApiError ? failure : undefined);
  }, [failure, queryClient, unavailable]);

  const loadedOptions = useMemo(
    () => (outOfScope ? [] : (query.data ?? []).map(toOption)),
    [outOfScope, query.data, toOption],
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
        title={`The ${noun} cannot be read.`}
        description="Reload the page to read them again."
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
          title={`Could not load ${noun}.`}
          action={(
            <Button
              label="Retry"
              aria-label={`Retry loading ${noun}`}
              variant="secondary"
              isLoading={query.isFetching}
              isDisabled={isDisabled}
              onClick={() => void query.refetch()}
            />
          )}
        />
      )}
      <MultiSelector
        label={label}
        description={description}
        placeholder={loading ? `Loading ${noun}` : nothingToPick ? emptyPlaceholder : placeholder}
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

function vendorOption(vendor: Vendor): LinkedRecordOption {
  const details = [
    vendor.processingRole !== "none" ? processingRoleLabels[vendor.processingRole] : undefined,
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
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.vendors(access)}
      fetchPage={async (before, signal) => {
        const page = await listVendors({ view: "all", search: "" }, before, signal);
        return { items: page.vendors, nextBefore: page.nextBefore };
      }}
      toOption={vendorOption}
      label="Processors"
      noun="vendors"
      description="Vendors that process personal data for this activity."
      placeholder="Choose vendors"
      emptyPlaceholder="No vendors recorded yet"
      searchPlaceholder="Search vendors"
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
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.controls(access)}
      fetchPage={async (before, signal) => {
        const page = await listControls(access, before, signal);
        return { items: page.controls, nextBefore: page.nextBefore };
      }}
      toOption={controlOption}
      label="Security measures"
      noun="controls"
      description="Controls from the control register that protect this processing activity."
      placeholder="Choose controls"
      emptyPlaceholder="No controls recorded yet"
      searchPlaceholder="Search controls"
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

function scopeOption(entry: ScopeEntry): LinkedRecordOption {
  return {
    id: entry.id,
    label: entry.name,
    description: scopeKinds[entry.kind],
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
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.scopeEntries(access)}
      fetchPage={(before, signal) => listScopeEntries(access, before, signal)}
      toOption={scopeOption}
      label="Systems"
      noun="program scope entries"
      description="Systems, entities, and environments in program scope where this processing takes place."
      placeholder="Choose systems"
      emptyPlaceholder="No program scope entries yet"
      searchPlaceholder="Search program scope"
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

function riskOption(risk: Risk): LinkedRecordOption {
  const details = [
    risk.likelihood ? `Likelihood: ${riskLevels[risk.likelihood]}` : undefined,
    risk.impact ? `Impact: ${riskLevels[risk.impact]}` : undefined,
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
  return (
    <MultiRecordLinkField
      queryKey={processingActivityLinkKeys.risks(access)}
      fetchPage={(before, signal) => listRisks(access, before, signal)}
      toOption={riskOption}
      label="Linked risks"
      noun="risks"
      description="Risks from the risk register identified for this processing activity."
      placeholder="Choose risks"
      emptyPlaceholder="No risks recorded yet"
      searchPlaceholder="Search risks"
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
  return (
    <PersonPicker
      access={access}
      role={role}
      label={label}
      description={description}
      placeholder={placeholder}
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

export interface DpiaApproverEligibility {
  ready: boolean;
  hasOtherOperators: boolean;
}

export interface DpiaApproversState extends DpiaApproverEligibility {
  options: readonly PickerPerson[];
  loading: boolean;
  isError: boolean;
  isFetching: boolean;
  outOfScope: boolean;
  refetch: () => void;
}

/**
 * Loads all active workspace operators for DPIA approval, disabling the signed-in operator
 * and reporting whether another active operator exists in the workspace.
 */
export function useDpiaApprovers(
  access: WorkspaceAccess,
  enabled: boolean,
  onAuthFailure: (error?: ApiError) => void,
): DpiaApproversState {
  const queryClient = useQueryClient();
  const queryKey = processingActivityLinkKeys.dpiaApprovers(access);
  const keyHash = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    setUnavailable(false);
  }, [keyHash]);

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAllActiveOperators(access, signal),
    enabled: enabled && !unavailable,
  });

  const failure = query.error;
  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    if (!isAuthError(failure)) onAuthFailureRef.current(failure instanceof ApiError ? failure : undefined);
  }, [failure, queryClient, unavailable]);

  const options = useMemo(
    () => (outOfScope ? [] : (query.data ?? [])),
    [outOfScope, query.data],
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
    refetch: () => {
      void query.refetch();
    },
  };
}

/**
 * Independent DPIA approver picker backed by `PersonPicker` in `ListSource` mode.
 * Pages through all active workspace operators, disables the signed-in operator so they
 * cannot select themselves, and notifies the parent once operator eligibility is known.
 */
export function DpiaApproverPicker({
  access,
  approvers,
  label = "Approver",
  description,
  placeholder,
  value,
  onChange,
  onAuthFailure,
  onEligibilityChange,
  knownPeople,
  enabled = true,
  isRequired = false,
  isOptional = false,
  isDisabled = false,
  status,
}: {
  access: WorkspaceAccess;
  approvers?: DpiaApproversState;
  label?: string;
  description?: string;
  placeholder?: string;
  value: string;
  onChange: (memberId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
  onEligibilityChange?: (state: DpiaApproverEligibility) => void;
  knownPeople?: readonly PersonRecord[];
  enabled?: boolean;
  isRequired?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: LinkFieldStatus;
}) {
  const internal = useDpiaApprovers(access, enabled && approvers === undefined, onAuthFailure);
  const state = approvers ?? internal;
  const onEligibilityChangeRef = useRef(onEligibilityChange);
  onEligibilityChangeRef.current = onEligibilityChange;

  useEffect(() => {
    if (!enabled) return;
    onEligibilityChangeRef.current?.({ ready: state.ready, hasOtherOperators: state.hasOtherOperators });
  }, [enabled, state.ready, state.hasOtherOperators]);

  if (state.outOfScope) {
    return (
      <PageFailure
        kind="denied"
        announcement="status"
        title="Operators could not be verified."
        description="Reload the page to read workspace operators again."
      />
    );
  }

  return (
    <TightStack>
      {state.isError && (
        <PageFailure
          kind="load"
          title="Could not load operators."
          action={(
            <Button
              label="Retry"
              aria-label="Retry loading operators"
              variant="secondary"
              isLoading={state.isFetching}
              isDisabled={isDisabled}
              onClick={state.refetch}
            />
          )}
        />
      )}
      <PersonPicker
        people={state.options}
        label={label}
        description={description}
        placeholder={state.loading ? "Loading operators" : placeholder}
        value={value}
        onChange={onChange}
        knownPeople={knownPeople}
        isRequired={isRequired}
        isOptional={isOptional}
        isDisabled={isDisabled}
        status={status}
      />
    </TightStack>
  );
}
