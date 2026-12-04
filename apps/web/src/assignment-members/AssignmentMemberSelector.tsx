import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { ComplexSelector, type ComplexSelectorStatus } from "@astryxdesign/core/ComplexSelector";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useListFocus } from "@astryxdesign/core/hooks";
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { UNNAMED_PERSON_LABEL, type PersonRecord } from "../ui/Person";
import type { AssignmentRole } from "./transport";
import { useAssignmentMembers } from "./useAssignmentMembers";
import "./assignment-members.css";

export interface AssignmentMemberSelectorProps {
  access: WorkspaceAccess;
  role: AssignmentRole;
  label: string;
  value: string;
  onChange: (memberId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
  onReturnedIdsChange?: (returnedIds: ReadonlySet<string>) => void;
  description?: string;
  placeholder?: string;
  isRequired?: boolean;
  isDisabled?: boolean;
  status?: ComplexSelectorStatus;
  width?: string;
  /** People the caller already knows by name, such as the current owner, so the trigger names them before the list loads. */
  knownPeople?: readonly PersonRecord[];
}

/** A member's label: the display name, `Name not set` when it is empty, the ID only when no name was returned. */
function memberLabel(memberId: string, names: ReadonlyMap<string, string>): { text: string; isId: boolean } {
  const name = names.get(memberId);
  if (name === undefined) return { text: memberId, isId: true };
  return { text: name.trim() || UNNAMED_PERSON_LABEL, isId: false };
}

const ROLE_NOUN: Record<AssignmentRole, string> = {
  tester: "tester",
  operator: "operator",
  reviewer: "reviewer",
  participant: "participant",
};

/**
 * Reusable member picker backed by `GET /api/workspace/members`, Astryx `ComplexSelector`,
 * literal prefix search, cursor paging, and `useListFocus` keyboard navigation.
 */
export function AssignmentMemberSelector({
  access,
  role,
  label,
  value,
  onChange,
  onAuthFailure,
  onReturnedIdsChange,
  description,
  placeholder = `Select ${ROLE_NOUN[role]}`,
  isRequired = false,
  isDisabled = false,
  status,
  width = "min(100%, 20rem)",
  knownPeople,
}: AssignmentMemberSelectorProps) {
  const members = useAssignmentMembers({
    access,
    role,
    value,
    onChange,
    onAuthFailure,
    onReturnedIdsChange,
  });

  const triggerRef = useRef<HTMLElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const restoreFocusOnCloseRef = useRef(false);
  const [pendingFocusMemberId, setPendingFocusMemberId] = useState<string | null>(null);

  useEffect(() => {
    if (!members.isOpen) return;
    const handleWindowKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        restoreFocusOnCloseRef.current = true;
      }
    };
    window.addEventListener("keydown", handleWindowKeyDown, true);
    return () => window.removeEventListener("keydown", handleWindowKeyDown, true);
  }, [members.isOpen]);

  const { handleOpenChange: notifyOpenChange } = members;
  const handleOpenChange = useCallback(
    (open: boolean) => {
      notifyOpenChange(open);
      if (open) {
        restoreFocusOnCloseRef.current = false;
      } else if (restoreFocusOnCloseRef.current) {
        restoreFocusOnCloseRef.current = false;
        triggerRef.current?.focus();
      }
    },
    [notifyOpenChange],
  );

  const listFocus = useListFocus<HTMLDivElement>({
    itemSelector: '[role="option"]',
    orientation: "vertical",
    wrap: false,
    hasHomeEnd: true,
    hasRovingTabIndex: true,
  });

  useEffect(() => {
    if (!pendingFocusMemberId) return;
    const items = listFocus.getItems();
    const targetIndex = items.findIndex(
      (element) => element.getAttribute("data-member-id") === pendingFocusMemberId,
    );
    if (targetIndex >= 0) {
      listFocus.focusItem(targetIndex);
      setPendingFocusMemberId(null);
    }
  }, [listFocus, members.memberIds, pendingFocusMemberId]);

  const handleSearchKeyDown = useCallback(
    (event: KeyboardEvent<HTMLInputElement>) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        listFocus.focusFirst();
      } else if (event.key === "Enter") {
        // Prevent submitting an outer <form> while filtering member IDs.
        event.preventDefault();
      }
    },
    [listFocus],
  );

  const handleListKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      if (event.key === "ArrowUp") {
        const items = listFocus.getItems();
        if (items.length > 0 && document.activeElement === items[0]) {
          event.preventDefault();
          searchInputRef.current?.focus();
          return;
        }
      }
      listFocus.handleKeyDown(event);
    },
    [listFocus],
  );

  const roleNoun = ROLE_NOUN[role];
  const names = new Map(members.names);
  for (const person of knownPeople ?? []) if (!names.has(person.id)) names.set(person.id, person.displayName);
  const selected = value ? memberLabel(value, names) : null;
  const shownNames = members.memberIds.map((memberId) => memberLabel(memberId, names).text);

  return (
    <ComplexSelector<string>
      ref={triggerRef}
      variant="input"
      label={label}
      description={description}
      isRequired={isRequired}
      isDisabled={isDisabled}
      status={status}
      value={value}
      onChange={(nextValue) => {
        members.commitSelection(nextValue);
      }}
      onOpenChange={handleOpenChange}
      triggerLabel={
        selected ? (
          selected.isId ? <Code size="inherit"><bdi>{selected.text}</bdi></Code> : <bdi>{selected.text}</bdi>
        ) : undefined
      }
      placeholder={placeholder}
      width={width}
      containerClassName="assignment-member-selector"
      controlClassName="assignment-member-control"
    >
      {(_currentValue, commitValue, close) => (
        <VStack gap={3} className="assignment-member-popup">
          <TextInput
            ref={searchInputRef}
            label={`Filter ${roleNoun} members`}
            placeholder="Start of a name or member ID"
            value={members.prefix}
            onChange={members.setPrefix}
            onKeyDown={handleSearchKeyDown}
            startIcon="search"
            autoCapitalize="none"
            hasAutoCorrect={false}
            hasSpellCheck={false}
            size="sm"
            width="100%"
          />

          {members.loading && (
            <HStack gap={2} vAlign="center" role="status" className="assignment-member-status">
              <Spinner size="sm" aria-label={`Loading ${roleNoun} members`} />
              <Text type="supporting" color="secondary">
                Loading {roleNoun} members...
              </Text>
            </HStack>
          )}

          {!members.loading && members.error && (
            <Banner
              status="error"
              role="alert"
              title={members.error}
              endContent={
                <Button
                  type="button"
                  label="Retry"
                  size="sm"
                  onClick={members.retry}
                />
              }
            />
          )}

          {!members.loading && !members.error && members.memberIds.length === 0 && (
            <Text as="p" type="supporting" color="secondary" role="status" className="assignment-member-empty">
              {members.prefix.trim().length > 0
                ? `No ${roleNoun} members match "${members.prefix.trim()}".`
                : `No provisioned ${roleNoun} members found in this workspace.`}
            </Text>
          )}

          {!members.loading && !members.error && members.memberIds.length > 0 && (
            <div
              ref={listFocus.listRef}
              role="listbox"
              aria-label={`Available ${roleNoun} members`}
              className="assignment-member-list"
              onKeyDown={handleListKeyDown}
              onFocus={listFocus.handleFocus}
            >
              {members.memberIds.map((memberId) => {
                const isSelected = memberId === value;
                const label = memberLabel(memberId, names);
                const shared = !label.isId && shownNames.filter((text) => text === label.text).length > 1;
                return (
                  <button
                    key={memberId}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-member-id={memberId}
                    className={
                      isSelected
                        ? "assignment-member-option assignment-member-option-selected"
                        : "assignment-member-option"
                    }
                    onClick={() => {
                      if (members.isReturnedMember(memberId)) {
                        restoreFocusOnCloseRef.current = true;
                        commitValue(memberId);
                        close();
                      }
                    }}
                  >
                    {label.isId ? (
                      <Code size="inherit" className="assignment-member-code">
                        <bdi>{memberId}</bdi>
                      </Code>
                    ) : (
                      <VStack gap={0} className="assignment-member-name">
                        <Text type="body"><bdi>{label.text}</bdi></Text>
                        {shared && <Text type="supporting" color="secondary"><bdi>{memberId}</bdi></Text>}
                      </VStack>
                    )}
                    {isSelected && <Icon icon="check" size="sm" color="accent" />}
                  </button>
                );
              })}
            </div>
          )}

          {!members.loading && !members.error && members.loadMoreError && (
            <Banner
              status="error"
              role="alert"
              title={members.loadMoreError}
              endContent={
                <Button
                  type="button"
                  label="Retry"
                  size="sm"
                  onClick={() => {
                    void members.loadMore().then((firstNewId) => {
                      if (firstNewId) setPendingFocusMemberId(firstNewId);
                    });
                  }}
                />
              }
            />
          )}

          {!members.loading && !members.error && members.nextAfter !== null && (
            <Button
              type="button"
              label="Load more"
              variant="secondary"
              size="sm"
              width="100%"
              isLoading={members.loadingMore}
              isDisabled={members.loadingMore}
              onClick={() => {
                void members.loadMore().then((firstNewId) => {
                  if (firstNewId) setPendingFocusMemberId(firstNewId);
                });
              }}
            />
          )}
        </VStack>
      )}
    </ComplexSelector>
  );
}
