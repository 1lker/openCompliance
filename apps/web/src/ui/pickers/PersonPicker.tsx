import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type SearchableItem,
  type SearchSource,
  type TypeaheadStatus,
} from "@astryxdesign/core/Typeahead";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { listAssignmentMembers, type AssignmentMember, type AssignmentRole } from "../../assignment-members/transport";
import { distinctContactEmail } from "../../people/personRecord";
import { sameMemberScope } from "../../shared/access";
import { withRequestTimeout } from "../../shared/timeouts";
import { roleLabels } from "../../workspace-nav";
import { UNKNOWN_MEMBER_LABEL, UNNAMED_PERSON_LABEL, type PersonRecord } from "../Person";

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
  /** Optional reason disabling an otherwise selectable member (such as the current owner of every selected item). */
  disabledMemberReason?: (memberId: string) => string | undefined;
  people?: never;
};

/** People the caller already read from the server, such as the eligible reviewers of the member directory. */
type ListSource = {
  people: readonly PickerPerson[];
  access?: never;
  role?: never;
  onAuthFailure?: never;
  onReturnedIdsChange?: never;
  disabledMemberReason?: never;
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

/** The menu shows every person a server page or a list holds; it never drops some of them unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

function isScopeFailure(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403 || failure.status === 404);
}

/** The name a server page gives a member: the display name it sent, or `Unknown member` when it sent no person for the ID. */
function pageName(memberId: string, members: ReadonlyMap<string, AssignmentMember>): string {
  const member = members.get(memberId);
  return member ? member.displayName : UNKNOWN_MEMBER_LABEL;
}

/** A person's supporting line from the server: the role, then a contact email distinct from their display name. */
function serverDetail(roleLabel: string, member: AssignmentMember | undefined): string {
  const contactEmail = member ? distinctContactEmail(member.displayName, member.contactEmail) : undefined;
  return [roleLabel, contactEmail].filter(Boolean).join(" · ");
}

function matches(person: PickerPerson, query: string): boolean {
  const text = query.trim().toLowerCase();
  return text === "" || person.displayName.toLowerCase().includes(text) || person.memberId.startsWith(text);
}

/**
 * Marks the option that holds a choice that cannot be made, such as a person or a control, as disabled where
 * assistive technology reads it, and keeps a press on it from choosing anything, clearing the search or taking focus
 * out of the search box. The Astryx list draws the option itself, and its option takes focus on a press unless the
 * press is held back.
 */
export function UnavailableOption({ children }: { children: ReactNode }) {
  const mark = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const option = mark.current?.closest<HTMLElement>('[role="option"]');
    if (!option) return undefined;
    const keep = (event: Event) => {
      event.stopPropagation();
      event.preventDefault();
    };
    const keepFocus = (event: Event) => event.preventDefault();
    option.setAttribute("aria-disabled", "true");
    option.addEventListener("click", keep, true);
    option.addEventListener("mousedown", keepFocus, true);
    return () => {
      option.removeAttribute("aria-disabled");
      option.removeEventListener("click", keep, true);
      option.removeEventListener("mousedown", keepFocus, true);
    };
  }, []);
  return <div ref={mark} className="oc-person-picker-option">{children}</div>;
}

/** Enter on an option that cannot be chosen keeps the search and the list as they are. */
export function useUnavailableOptionGuard(input: { readonly current: HTMLInputElement | null }) {
  useEffect(() => {
    const field = input.current;
    if (!field) return undefined;
    const keep = (event: KeyboardEvent) => {
      if (event.key !== "Enter") return;
      const active = field.getAttribute("aria-activedescendant");
      if (active && field.ownerDocument.getElementById(active)?.getAttribute("aria-disabled") === "true") {
        event.preventDefault();
        event.stopPropagation();
      }
    };
    field.addEventListener("keydown", keep);
    return () => field.removeEventListener("keydown", keep);
  }, [input]);
}

/**
 * The one member picker: an Astryx `Typeahead` that offers people by display name with their role and contact,
 * opens with the first server page on focus, and asks the server again for each search (pattern 9).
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
  // The last read with no search found nobody: the role has no members in this workspace yet.
  const [nobody, setNobody] = useState(false);
  // The server holds more people for the last search than one page shows.
  const [hasMore, setHasMore] = useState(false);
  // Chosen members the field asked the server about because it knew no name for them.
  const [lookedUp, setLookedUp] = useState<ReadonlySet<string>>(() => new Set());
  // The chosen member whose lookup failed: their name is not known, which is not the same as no such member.
  const [lookupFailed, setLookupFailed] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const returned = useRef<Set<string>>(new Set());
  const input = useRef<HTMLInputElement>(null);
  const menu = useRef<BaseTypeaheadHandle>(null);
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
    setLookedUp(new Set());
    setLookupFailed("");
    setLoadError(false);
    setNobody(false);
    setHasMore(false);
    latest.current.onReturnedIdsChange?.(returned.current);
    if (latest.current.value !== "") latest.current.onChange("");
  }, [scopeKey]);

  useUnavailableOptionGuard(input);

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
      const search = prefix.trim();
      try {
        const page = await listAssignmentMembers({
          workspaceId: current.access.workspaceId,
          memberId: current.access.memberId,
          role: current.role,
          ...(search !== "" ? { prefix: search } : {}),
        }, withRequestTimeout(own.signal));
        if (own.signal.aborted) return [];
        if (!sameMemberScope(page.access, current.access)) {
          current.onAuthFailure?.();
          return [];
        }
        setLoadError(false);
        setHasMore(page.nextAfter !== null);
        if (search === "") setNobody(page.memberIds.length === 0);
        const members = new Map((page.members ?? []).map((member) => [member.memberId, member]));
        if (page.memberIds.length > 0) {
          setNames((previous) => new Map([...previous, ...page.memberIds.map((id) => [id, pageName(id, members)] as const)]));
        }
        const before = returned.current.size;
        for (const id of page.memberIds) returned.current.add(id);
        if (returned.current.size !== before) current.onReturnedIdsChange?.(new Set(returned.current));
        return page.memberIds.map((memberId) => {
          const disabledReason = latest.current.disabledMemberReason?.(memberId);
          return toItem({
            memberId,
            displayName: pageName(memberId, members),
            // Drop contact email on disabled options so the disabled reason stays fully readable at narrow widths.
            detail: disabledReason ? roleLabel : serverDetail(roleLabel, members.get(memberId)),
            disabledReason,
          });
        });
      } catch (failure: unknown) {
        if (own.signal.aborted && !(failure instanceof DOMException && failure.name === "TimeoutError")) return [];
        if (isScopeFailure(failure)) {
          if (latest.current.value !== "") latest.current.onChange("");
          latest.current.onAuthFailure?.(failure);
          return [];
        }
        setLoadError(true);
        if (search === "") return [];
        // A failed search leaves the list closed: the banner under the field is the one place that says so and
        // offers Retry. An empty answer would open the list over it.
        menu.current?.close();
        throw failure;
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
  const nameKnown = value !== "" && allNames.has(value);

  // A field that opens with someone chosen names them before anyone opens the list.
  useEffect(() => {
    const current = latest.current;
    if (value === "" || nameKnown || lookedUp.has(value) || lookupFailed === value || !current.access || !current.role) {
      return undefined;
    }
    const controller = new AbortController();
    const done = () => setLookedUp((previous) => new Set(previous).add(value));
    void listAssignmentMembers({
      workspaceId: current.access.workspaceId,
      memberId: current.access.memberId,
      role: current.role,
      prefix: value,
    }, withRequestTimeout(controller.signal)).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (current.access && !sameMemberScope(page.access, current.access)) {
          current.onAuthFailure?.();
          return;
        }
        if (page.memberIds.includes(value)) {
          const members = new Map((page.members ?? []).map((member) => [member.memberId, member]));
          setNames((previous) => new Map(previous).set(value, pageName(value, members)));
        }
        done();
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isScopeFailure(failure)) {
          if (latest.current.value !== "") latest.current.onChange("");
          latest.current.onAuthFailure?.(failure);
          return;
        }
        setLookupFailed(value);
      },
    );
    return () => controller.abort();
  }, [lookedUp, lookupFailed, nameKnown, scopeKey, value]);

  const selected: PersonItem | null = value === ""
    ? null
    : nameKnown
      ? { id: value, label: allNames.get(value)?.trim() || UNNAMED_PERSON_LABEL }
      : lookedUp.has(value) || !access
        ? { id: value, label: UNKNOWN_MEMBER_LABEL }
        : null;
  const roleNoun = role ? roleLabels[role].toLowerCase() : "person";
  const failure = "People could not be loaded.";
  const failed = loadError || (value !== "" && !nameKnown && lookupFailed === value);
  const fieldStatus: TypeaheadStatus | undefined = nobody && !loadError
    ? { type: "warning", message: `No ${roleNoun} members in this workspace yet. Add one in Members.` }
    : status;
  const menuErrorMessage = menuOpen && fieldStatus?.type === "error" && fieldStatus.message
    ? fieldStatus.message
    : undefined;

  // One block: a failure and its Retry stay under this field in any row of fields.
  return (
    <VStack gap={2} hAlign="stretch" width={width}>
      <Typeahead<PersonItem>
        ref={input}
        handleRef={menu}
        label={label}
        description={description}
        placeholder={placeholder ?? "Search by name"}
        searchSource={source}
        value={selected}
        onChange={(item) => {
          if (!item?.auxiliaryData?.disabledReason) onChange(item?.id ?? "");
        }}
        onOpenChange={setMenuOpen}
        hasEntriesOnFocus
        maxMenuItems={EVERY_RESULT}
        isRequired={isRequired}
        isOptional={isOptional}
        isDisabled={isDisabled}
        width={width === undefined ? undefined : "100%"}
        startIcon="search"
        emptySearchText={loadError ? failure : `No ${roleNoun} matches this name`}
        status={fieldStatus}
        menu={{
          role: "listbox",
          render: ({ listbox, isEmptySearch }) => (
            <>
              {menuErrorMessage && (
                <div aria-hidden="true">
                  <VStack paddingInline={3} paddingBlock={2}>
                    <div className="oc-person-picker-menu-error">
                      <span className="oc-person-picker-menu-error-icon">
                        <Icon icon="error" size="sm" color="inherit" />
                      </span>
                      <span>{menuErrorMessage}</span>
                    </div>
                  </VStack>
                  <Divider />
                </div>
              )}
              {listbox}
              {hasMore && !isEmptySearch && (
                <VStack paddingInline={3} paddingBlock={2}>
                  <Text as="p" type="supporting" color="secondary">
                    More people match. Type more of the name to narrow the list.
                  </Text>
                </VStack>
              )}
            </>
          ),
        }}
        renderItem={(item) => {
          const reason = item.auxiliaryData?.disabledReason;
          const option = (
            <TypeaheadItem
              item={item}
              isDisabled={Boolean(reason)}
              className="oc-person-picker-option"
              description={[reason, item.auxiliaryData?.detail].filter(Boolean).join(" · ") || undefined}
            />
          );
          return reason ? <UnavailableOption>{option}</UnavailableOption> : option;
        }}
      />
      {failed && (
        <Banner
          status="error"
          role="alert"
          title={failure}
          endContent={(
            <Button
              label="Retry"
              variant="secondary"
              isDisabled={isDisabled}
              onClick={() => {
                // A failed lookup of the chosen person is read again; a failed list is opened again.
                setLookupFailed("");
                if (!loadError) return;
                input.current?.focus();
                menu.current?.open();
              }}
            />
          )}
        />
      )}
    </VStack>
  );
}
