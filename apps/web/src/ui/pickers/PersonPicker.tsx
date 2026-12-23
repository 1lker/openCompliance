import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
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
import {
  listAssignmentMembers, type AssignmentMember, type AssignmentRole, type ListAssignmentMembersQuery, type MemberPage,
} from "../../assignment-members/transport";
import { distinctContactEmail } from "../../people/personRecord";
import { sameMemberScope } from "../../shared/access";
import { withRequestTimeout } from "../../shared/timeouts";
import type { PersonRecord } from "../Person";
import { PersonAvatar } from "../PersonAvatar";
import { MoreMatches } from "./MoreMatches";
import { Notice } from "../states/Notice";

/**
 * A person the picker offers: who they are, their role or contact as supporting text, and, for someone who
 * cannot be chosen, the reason, shown on the disabled row.
 */
export type PickerPerson = { memberId: string; displayName: string; detail?: string; disabledReason?: string };

/** An option: a person from the server carries their role, worded when the option is drawn, and their contact email. */
type PersonItem = SearchableItem<{ detail?: string; role?: AssignmentRole; contactEmail?: string; disabledReason?: string }>;

/** People offered from the server, one bounded page per search, for one or more assignment roles. */
type RoleSource = {
  access: WorkspaceAccess;
  onAuthFailure: (error?: ApiError) => void;
  /** Every member ID the server has returned in this scope, for forms that only submit a returned member. */
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
  /** Optional reason disabling an otherwise selectable member (such as the current owner of every selected item). */
  disabledMemberReason?: (memberId: string) => string | undefined;
  /** Restricts `role=operator` queries to internal members whose presets grant this capability. */
  capability?: ListAssignmentMembersQuery["capability"];
  /** Minimum reach required for `capability` on `role=operator` queries. */
  reach?: ListAssignmentMembersQuery["reach"];
  /** Restricts `role=operator` queries to internal members who may own this kind of record. */
  ownerOf?: ListAssignmentMembersQuery["ownerOf"];
  people?: never;
  readPage?: never;
  pageKey?: never;
} & ({ role: AssignmentRole; roles?: never } | { roles: readonly AssignmentRole[]; role?: never });

/**
 * People offered from a member route of the caller's, one bounded page per search, such as the members who may take
 * over a kind of work. Each member on the page carries their role.
 */
type PageSource = {
  access: WorkspaceAccess;
  onAuthFailure: (error?: ApiError) => void;
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
  disabledMemberReason?: (memberId: string) => string | undefined;
  /** Reads the page of people whose ID or name starts with `prefix` (empty for the first page). */
  readPage: (prefix: string, signal: AbortSignal) => Promise<MemberPage>;
  /** Names the route and its scope: a new key forgets every name, every returned ID and the chosen member. */
  pageKey: string;
  role?: never;
  roles?: never;
  capability?: never;
  reach?: never;
  ownerOf?: never;
  people?: never;
};

/** People the caller already read from the server, such as the eligible reviewers of the member directory. */
type ListSource = {
  people: readonly PickerPerson[];
  access?: never;
  role?: never;
  roles?: never;
  capability?: never;
  reach?: never;
  ownerOf?: never;
  onAuthFailure?: never;
  onReturnedIdsChange?: never;
  disabledMemberReason?: never;
  readPage?: never;
  pageKey?: never;
};

export type ReadRoleLabels = (ids: readonly string[], signal: AbortSignal) => Promise<ReadonlyMap<string, string>>;

export type PersonPickerProps = (RoleSource | PageSource | ListSource) & {
  label: string;
  /** Permission labels for views that can read the member directory. */
  readRoleLabels?: ReadRoleLabels;
  /** Inside an owner selector the search and its options share the selector surface. */
  currentOwnerId?: string;
  /** The chosen member ID, or an empty string. */
  value: string;
  onChange: (memberId: string) => void;
  /** Help for the field, behind the (i) after its label. */
  labelTooltip?: string;
  /** A state the reader must see under the label (the current owner left, the list could not be read). */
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
function pageName(memberId: string, members: ReadonlyMap<string, AssignmentMember>): string | null {
  return members.get(memberId)?.displayName ?? null;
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
  const { t, i18n } = useTranslation("security-operations");
  const {
    label,
    value,
    onChange,
    labelTooltip,
    description,
    placeholder,
    isRequired = false,
    isOptional = false,
    isDisabled = false,
    status,
    width = "100%",
    knownPeople,
  } = props;
  const [names, setNames] = useState<ReadonlyMap<string, string | null>>(() => new Map());
  const [loadError, setLoadError] = useState(false);
  // The last read with no search found nobody: the role has no members in this workspace yet.
  const [nobody, setNobody] = useState(false);
  // The server holds more people for the last search than one page shows.
  const [hasMore, setHasMore] = useState(false);
  // Chosen members the field asked the server about because it knew no name for them.
  const [lookedUp, setLookedUp] = useState<ReadonlySet<string>>(() => new Set());
  // The chosen member whose lookup failed: their name is not known, which is not the same as no such member.
  const [lookupFailed, setLookupFailed] = useState("");
  const [results, setResults] = useState<HTMLDivElement | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const returned = useRef<Set<string>>(new Set());
  const input = useRef<HTMLInputElement>(null);
  const menu = useRef<BaseTypeaheadHandle>(null);
  const latest = useRef(props);
  latest.current = props;
  const words = useRef(t);
  words.current = t;

  const access = props.access;
  const role = props.role;
  const rolesKey = props.roles ? props.roles.join(",") : role ?? "";
  const activeRoles = useMemo<AssignmentRole[]>(
    () => (rolesKey ? (rolesKey.split(",") as AssignmentRole[]) : []),
    [rolesKey],
  );
  const singleRole = activeRoles.length === 1 ? activeRoles[0] : undefined;
  const scopeKey = access
    ? JSON.stringify([
      access.workspaceId, access.memberId, access.role, rolesKey, props.capability ?? "", props.reach ?? "", props.ownerOf ?? "", props.pageKey ?? "",
    ])
    : "";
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
  // A new source drops the read under way and leaves the list closed, so new words never make one: the settings read
  // can bring them while the people load.
  const source = useMemo<SearchSource<PersonItem>>(() => {
    const nameOf = (displayName: string) => displayName.trim() || words.current("assignment.unnamed");
    const toItem = ({ memberId, displayName, detail, disabledReason }: PickerPerson): PersonItem => ({
      id: memberId,
      label: nameOf(displayName),
      auxiliaryData: { detail, disabledReason },
    });
    if (peopleKey !== "") {
      const find = (query: string) => (latest.current.people ?? []).filter((person) => matches(person, query)).map(toItem);
      return { search: find, bootstrap: () => find("") };
    }
    let controller: AbortController | null = null;
    const read = async (prefix: string): Promise<PersonItem[]> => {
      const current = latest.current;
      const rolesToRead = current.roles ?? (current.role ? [current.role] : []);
      const readPage = current.readPage;
      if (!current.access || (rolesToRead.length === 0 && !readPage)) return [];
      controller?.abort();
      const own = new AbortController();
      controller = own;
      const search = prefix.trim();
      try {
        const currentAccess = current.access;
        const pages = readPage
          ? await readPage(search, withRequestTimeout(own.signal)).then((page) => [{ role: undefined, page }])
          : await Promise.all(rolesToRead.map(async (targetRole) => ({
            role: targetRole,
            page: await listAssignmentMembers({
              workspaceId: currentAccess.workspaceId,
              memberId: currentAccess.memberId,
              role: targetRole,
              ...(targetRole === "operator" && current.capability !== undefined
                ? { capability: current.capability, ...(current.reach !== undefined ? { reach: current.reach } : {}) }
                : {}),
              ...(targetRole === "operator" && current.ownerOf !== undefined ? { ownerOf: current.ownerOf } : {}),
              ...(search !== "" ? { prefix: search } : {}),
            }, withRequestTimeout(own.signal)),
          })));
        if (own.signal.aborted) return [];
        if (pages.some(({ page }) => !sameMemberScope(page.access, currentAccess))) {
          current.onAuthFailure?.();
          return [];
        }
        setLoadError(false);
        setHasMore(pages.some(({ page }) => page.nextAfter !== null));
        const seen = new Set<string>();
        const merged: Array<{
          memberId: string;
          displayName: string | null;
          role: AssignmentRole | undefined;
          member: AssignmentMember | undefined;
        }> = [];
        for (const { role: pageRole, page } of pages) {
          const members = new Map((page.members ?? []).map((member) => [member.memberId, member]));
          for (const memberId of page.memberIds) {
            if (seen.has(memberId)) continue;
            seen.add(memberId);
            merged.push({
              memberId,
              displayName: pageName(memberId, members),
              role: pageRole ?? members.get(memberId)?.role,
              member: members.get(memberId),
            });
          }
        }
        const labels = seen.size ? await current.readRoleLabels?.([...seen], withRequestTimeout(own.signal)) : undefined;
        if (own.signal.aborted) return [];
        if (rolesToRead.length > 1) {
          const unknown = words.current("assignment.unknown");
          merged.sort((left, right) =>
            (left.displayName ?? unknown).localeCompare(right.displayName ?? unknown) || left.memberId.localeCompare(right.memberId));
        }
        if (search === "") setNobody(merged.length === 0);
        if (merged.length > 0) {
          setNames((previous) => new Map([...previous, ...merged.map((entry) => [entry.memberId, entry.displayName] as const)]));
        }
        const before = returned.current.size;
        for (const entry of merged) returned.current.add(entry.memberId);
        if (returned.current.size !== before) current.onReturnedIdsChange?.(new Set(returned.current));
        return merged.map((entry) => {
          const disabledReason = latest.current.disabledMemberReason?.(entry.memberId);
          return {
            id: entry.memberId,
            label: nameOf(entry.displayName ?? words.current("assignment.unknown")),
            auxiliaryData: {
              detail: labels?.get(entry.memberId),
              role: entry.role,
              // Drop contact email on disabled options so the disabled reason stays fully readable at narrow widths.
              contactEmail: entry.member && !disabledReason
                ? distinctContactEmail(entry.member.displayName, entry.member.contactEmail)
                : undefined,
              disabledReason,
            },
          };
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
  }, [peopleKey, rolesKey, scopeKey]);

  const allNames = new Map(names);
  for (const person of props.people ?? []) allNames.set(person.memberId, person.displayName);
  for (const person of knownPeople ?? []) if (!allNames.has(person.id)) allNames.set(person.id, person.displayName);
  const nameKnown = value !== "" && allNames.has(value);

  // A field that opens with someone chosen names them before anyone opens the list.
  useEffect(() => {
    const current = latest.current;
    const rolesToRead = current.roles ?? (current.role ? [current.role] : []);
    const readPage = current.readPage;
    if (value === "" || nameKnown || lookedUp.has(value) || lookupFailed === value || !current.access
      || (rolesToRead.length === 0 && !readPage)) {
      return undefined;
    }
    const controller = new AbortController();
    const currentAccess = current.access;
    const done = () => setLookedUp((previous) => new Set(previous).add(value));
    void Promise.all(readPage ? [readPage(value, withRequestTimeout(controller.signal))] : (
      rolesToRead.map((targetRole) => listAssignmentMembers({
        workspaceId: currentAccess.workspaceId,
        memberId: currentAccess.memberId,
        role: targetRole,
        ...(targetRole === "operator" && current.capability !== undefined
          ? { capability: current.capability, ...(current.reach !== undefined ? { reach: current.reach } : {}) }
          : {}),
        ...(targetRole === "operator" && current.ownerOf !== undefined ? { ownerOf: current.ownerOf } : {}),
        prefix: value,
      }, withRequestTimeout(controller.signal))))).then(
      (pages) => {
        if (controller.signal.aborted) return;
        if (pages.some((page) => !sameMemberScope(page.access, currentAccess))) {
          current.onAuthFailure?.();
          return;
        }
        for (const page of pages) {
          if (page.memberIds.includes(value)) {
            const members = new Map((page.members ?? []).map((member) => [member.memberId, member]));
            setNames((previous) => new Map(previous).set(value, pageName(value, members)));
            break;
          }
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

  const selectedName = allNames.get(value);
  const selected: PersonItem | null = value === ""
    ? null
    : nameKnown
      ? { id: value, label: selectedName == null ? t("assignment.unknown") : selectedName.trim() || t("assignment.unnamed") }
      : lookedUp.has(value) || !access
        ? { id: value, label: t("assignment.unknown") }
        : null;
  const roleNoun = singleRole
    ? t(`translation:example.role.${singleRole}`).toLocaleLowerCase(i18n.language)
    : t(activeRoles.length > 1 ? "assignment.member" : "assignment.person");
  const failure = t("assignment.loadError");
  const failed = loadError || (value !== "" && !nameKnown && lookupFailed === value);
  const fieldStatus: TypeaheadStatus | undefined = nobody && !loadError
    ? {
        type: "warning",
        message: singleRole
          ? t("assignment.noMembers", { role: roleNoun })
          : t("assignment.noEligible"),
      }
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
        labelTooltip={labelTooltip}
        description={description}
        placeholder={placeholder ?? t("assignment.search")}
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
        startIcon={selected ? <PersonAvatar name={selectedName ?? undefined} /> : "search"}
        emptySearchText={loadError ? failure : t("assignment.noMatch", { role: roleNoun })}
        status={fieldStatus}
        menu={{
          role: "listbox",
          render: ({ listbox, isEmptySearch }) => {
            const content = (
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
                  <MoreMatches>{t("assignment.more")}</MoreMatches>
                )}
              </>
            );
            // Keep the options mounted through pointer-up. A press in this surface dismisses
            // the typeahead layer before its option receives the click.
            return results ? createPortal(content, results) : content;
          },
        }}
        renderItem={(item) => {
          const { detail, role: itemRole, contactEmail, disabledReason: reason } = item.auxiliaryData ?? {};
          const roleLabel = detail ?? (itemRole ? t(`translation:example.role.${itemRole}`) : undefined);
          const option = (
            <TypeaheadItem
              item={item}
              icon={item.id === props.currentOwnerId
                ? <span className="oc-current-owner"><Icon icon="check" size="sm" color="inherit" /></span>
                : <PersonAvatar name={item.label} />}
              isDisabled={Boolean(reason)}
              className="oc-person-picker-option"
              description={[reason, roleLabel, contactEmail].filter(Boolean).join(" · ") || undefined}
            />
          );
          return reason ? <UnavailableOption>{option}</UnavailableOption> : option;
        }}
      />
      {props.currentOwnerId !== undefined && <div ref={setResults} className="oc-owner-results" />}
      {failed && (
        <Notice
          status="error"
          title={failure}
          action={(
            <Button
              label={t("common.retry")}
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
