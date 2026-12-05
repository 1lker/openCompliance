import { Typeahead, TypeaheadItem, type SearchableItem, type SearchSource, type TypeaheadStatus } from "@astryxdesign/core/Typeahead";
import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { listAssignmentMembers, type AssignmentMember, type AssignmentRole } from "../../assignment-members/transport";
import { withRequestTimeout } from "../../requestTimeout";
import { roleLabels } from "../../workspace-nav";
import { UNNAMED_PERSON_LABEL, type PersonRecord } from "../Person";

/**
 * A person the picker offers: who they are, their role or contact as supporting text, and, for someone who
 * cannot be chosen, the reason, shown on the disabled row.
 */
export type PickerPerson = { memberId: string; displayName: string; detail?: string; disabledReason?: string };

type PersonItem = SearchableItem<{ detail?: string; disabledReason?: string }>;

/** People offered from the server, one bounded page per search, for one assignment role. */
type RoleSource = {
  access: WorkspaceAccess;
  role: AssignmentRole;
  onAuthFailure: (error?: ApiError) => void;
  /** Every member ID the server has returned in this scope, for forms that only submit a returned member. */
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
  people?: never;
};

/** People the caller already read from the server, such as the eligible reviewers of the member directory. */
type ListSource = {
  people: readonly PickerPerson[];
  access?: never;
  role?: never;
  onAuthFailure?: never;
  onReturnedIdsChange?: never;
};

export type PersonPickerProps = (RoleSource | ListSource) & {
  label: string;
  /** The chosen member ID, or an empty string. */
  value: string;
  onChange: (memberId: string) => void;
  description?: string;
  placeholder?: string;
  isRequired?: boolean;
  isOptional?: boolean;
  isDisabled?: boolean;
  status?: TypeaheadStatus;
  width?: string;
  /** People the caller already knows by name, such as the current owner, so the field names them before a search. */
  knownPeople?: readonly PersonRecord[];
};

function isScopeFailure(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403 || failure.status === 404);
}

/** A member's label: the display name, `Name not set` when it is empty, the ID only when no name was returned. */
function labelOf(memberId: string, names: ReadonlyMap<string, string>): string {
  const name = names.get(memberId);
  if (name === undefined) return memberId;
  return name.trim() || UNNAMED_PERSON_LABEL;
}

function matches(person: PickerPerson, query: string): boolean {
  const text = query.trim().toLowerCase();
  return text === "" || person.displayName.toLowerCase().includes(text) || person.memberId.startsWith(text);
}

/**
 * The one member picker: an Astryx `Typeahead` that offers people by display name with their role, opens
 * with the first server page on focus, and asks the server again for each search (pattern 9).
 */
export function PersonPicker(props: PersonPickerProps) {
  const {
    label,
    value,
    onChange,
    description,
    placeholder,
    isRequired = false,
    isOptional = false,
    isDisabled = false,
    status,
    width = "100%",
    knownPeople,
  } = props;
  const [names, setNames] = useState<ReadonlyMap<string, string>>(() => new Map());
  const [loadError, setLoadError] = useState(false);
  const returned = useRef<Set<string>>(new Set());
  const latest = useRef(props);
  latest.current = props;

  const access = props.access;
  const role = props.role;
  const scopeKey = access ? JSON.stringify([access.workspaceId, access.memberId, access.role, role]) : "";
  // A new scope forgets every name, every returned ID and the chosen member.
  const firstScope = useRef(scopeKey);
  useEffect(() => {
    if (firstScope.current === scopeKey) return;
    firstScope.current = scopeKey;
    returned.current = new Set();
    setNames(new Map());
    setLoadError(false);
    latest.current.onReturnedIdsChange?.(returned.current);
    if (latest.current.value !== "") latest.current.onChange("");
  }, [scopeKey]);

  const peopleKey = props.people ? JSON.stringify(props.people) : "";
  const source = useMemo<SearchSource<PersonItem>>(() => {
    const roleLabel = role ? roleLabels[role] : "";
    const toItem = (person: PickerPerson): PersonItem => ({
      id: person.memberId,
      label: person.displayName.trim() || UNNAMED_PERSON_LABEL,
      auxiliaryData: { detail: person.detail, disabledReason: person.disabledReason },
    });
    if (peopleKey !== "") {
      const find = (query: string) => (latest.current.people ?? []).filter((person) => matches(person, query)).map(toItem);
      return { search: find, bootstrap: () => find("") };
    }
    let controller: AbortController | null = null;
    const read = async (prefix: string): Promise<PersonItem[]> => {
      const current = latest.current;
      if (!current.access || !current.role) return [];
      controller?.abort();
      const own = new AbortController();
      controller = own;
      try {
        const page = await listAssignmentMembers({
          workspaceId: current.access.workspaceId,
          memberId: current.access.memberId,
          role: current.role,
          ...(prefix.trim() !== "" ? { prefix: prefix.trim() } : {}),
        }, withRequestTimeout(own.signal));
        if (own.signal.aborted) return [];
        const scope = page.access;
        if (scope.workspaceId !== current.access.workspaceId || scope.memberId !== current.access.memberId
          || scope.role !== current.access.role) {
          current.onAuthFailure?.();
          return [];
        }
        setLoadError(false);
        const named = new Map((page.members ?? []).map((member: AssignmentMember) => [member.memberId, member.displayName]));
        if (named.size > 0) setNames((previous) => new Map([...previous, ...named]));
        const before = returned.current.size;
        for (const id of page.memberIds) returned.current.add(id);
        if (returned.current.size !== before) current.onReturnedIdsChange?.(new Set(returned.current));
        return page.memberIds.map((memberId) => toItem({
          memberId,
          displayName: named.has(memberId) ? (named.get(memberId) ?? "") : memberId,
          detail: roleLabel,
        }));
      } catch (failure: unknown) {
        if (own.signal.aborted && !(failure instanceof DOMException && failure.name === "TimeoutError")) return [];
        if (isScopeFailure(failure)) {
          if (latest.current.value !== "") latest.current.onChange("");
          latest.current.onAuthFailure?.(failure);
          return [];
        }
        setLoadError(true);
        return [];
      }
    };
    return {
      search: (query) => read(query),
      bootstrap: () => read(""),
      cancel: () => controller?.abort(),
    };
    // The list source changes with its people; the server source only with its scope.
  }, [peopleKey, role, scopeKey]);

  const allNames = new Map(names);
  for (const person of props.people ?? []) allNames.set(person.memberId, person.displayName);
  for (const person of knownPeople ?? []) if (!allNames.has(person.id)) allNames.set(person.id, person.displayName);
  const selected: PersonItem | null = value ? { id: value, label: labelOf(value, allNames) } : null;
  const roleNoun = role ? roleLabels[role].toLowerCase() : "person";

  return (
    <Typeahead<PersonItem>
      label={label}
      description={description}
      placeholder={placeholder ?? "Search by name"}
      searchSource={source}
      value={selected}
      onChange={(item) => {
        if (!item?.auxiliaryData?.disabledReason) onChange(item?.id ?? "");
      }}
      hasEntriesOnFocus
      isRequired={isRequired}
      isOptional={isOptional}
      isDisabled={isDisabled}
      width={width}
      startIcon="search"
      emptySearchText={`No ${roleNoun} matches this name`}
      status={loadError ? { type: "error", message: "People could not be loaded. Type again to retry." } : status}
      renderItem={(item) => {
        const isUnavailable = Boolean(item.auxiliaryData?.disabledReason);
        return (
          <TypeaheadItem
            item={item}
            isDisabled={isUnavailable}
            // The list marks no option as disabled itself; this marks the person who cannot be chosen.
            aria-disabled={isUnavailable || undefined}
            description={[item.auxiliaryData?.detail, item.auxiliaryData?.disabledReason].filter(Boolean).join(" · ") || undefined}
          />
        );
      }}
    />
  );
}
