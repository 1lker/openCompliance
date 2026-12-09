import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector, type MultiSelectorOptionData } from "@astryxdesign/core/MultiSelector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useMemo } from "react";
import { Actions, ContentStack, TightStack, TokenList } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { PolicyAudienceGroup, PolicyDirectoryPerson } from "./transport";
import type { AudienceGroupSummary } from "./useAudienceGroupsPicker";
import type { AudiencePersonSummary } from "./useAudiencePeoplePicker";

export type AudiencePickerProps = {
  groups: readonly PolicyAudienceGroup[];
  people: readonly PolicyDirectoryPerson[];
  knownGroupsById?: ReadonlyMap<string, AudienceGroupSummary>;
  knownPeopleById?: ReadonlyMap<string, AudiencePersonSummary>;
  selectedGroupIds: readonly string[];
  selectedPersonIds: readonly string[];
  onGroupsChange: (groupIds: string[]) => void;
  onPeopleChange: (personIds: string[]) => void;
  groupsHasMore?: boolean;
  groupsLoadingMore?: boolean;
  onLoadMoreGroups?: () => void;
  groupsError?: string;
  onRetryGroups?: () => void;
  peopleHasMore?: boolean;
  peopleHasMultiplePages?: boolean;
  peopleLoading?: boolean;
  peopleLoadingMore?: boolean;
  onLoadMorePeople?: () => void;
  peopleSearchQuery?: string;
  onPeopleSearchChange?: (query: string) => void;
  peopleError?: string;
  onRetryPeople?: () => void;
  showGroups?: boolean;
  groupsLabel?: string;
  groupsDescription?: string;
  peopleLabel?: string;
  peopleDescription?: string;
  isLoading?: boolean;
  isDisabled?: boolean;
};

function personRoleTag(person: AudiencePersonSummary): string | null {
  if (person.memberRole === "participant") return "Participant";
  if (person.memberRole) return `Workspace ${person.memberRole}`;
  if (person.memberRole === null) return "Directory person";
  return null;
}

function personMetaParts(person: AudiencePersonSummary): string[] {
  return [
    person.email,
    person.department,
    personRoleTag(person),
  ].filter((part): part is string => Boolean(part && part.trim()));
}

/**
 * Multi-select audience picker for policy distribution (feature-scoped under policy-acknowledgements).
 * Allows selecting multiple audience groups and/or multiple directory people across paginated pages
 * and live server-side people searches without layout props or badges.
 */
export default function AudiencePicker({
  groups,
  people,
  knownGroupsById,
  knownPeopleById,
  selectedGroupIds,
  selectedPersonIds,
  onGroupsChange,
  onPeopleChange,
  groupsHasMore = false,
  groupsLoadingMore = false,
  onLoadMoreGroups,
  groupsError,
  onRetryGroups,
  peopleHasMore = false,
  peopleHasMultiplePages = false,
  peopleLoading = false,
  peopleLoadingMore = false,
  onLoadMorePeople,
  peopleSearchQuery = "",
  onPeopleSearchChange,
  peopleError,
  onRetryPeople,
  showGroups = true,
  groupsLabel = "Audience groups",
  groupsDescription = "Everyone currently active in a selected group is included, and later joiners are added automatically.",
  peopleLabel = "People",
  peopleDescription = "Choose one or more individuals directly. Search by name, email, or department.",
  isLoading = false,
  isDisabled = false,
}: AudiencePickerProps) {
  const activePeople = useMemo(() => people.filter((person) => person.active), [people]);

  const groupsById = useMemo(() => {
    const map = new Map<string, AudienceGroupSummary>();
    if (knownGroupsById) {
      for (const [id, group] of knownGroupsById) {
        map.set(id, group);
      }
    }
    for (const group of groups) {
      map.set(group.id, group);
    }
    return map;
  }, [groups, knownGroupsById]);

  const peopleById = useMemo(() => {
    const map = new Map<string, AudiencePersonSummary>();
    if (knownPeopleById) {
      for (const [id, person] of knownPeopleById) {
        map.set(id, person);
      }
    }
    for (const person of people) {
      map.set(person.id, person);
    }
    return map;
  }, [knownPeopleById, people]);

  const groupOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const group of groups) {
      seen.add(group.id);
      options.push({
        value: group.id,
        label: `${group.name} (${group.memberCount} ${group.memberCount === 1 ? "member" : "members"})`,
      });
    }
    for (const groupId of selectedGroupIds) {
      if (seen.has(groupId)) continue;
      seen.add(groupId);
      const known = groupsById.get(groupId);
      options.push({
        value: groupId,
        label: known
          ? `${known.name} (${known.memberCount} ${known.memberCount === 1 ? "member" : "members"})`
          : `Group ${groupId}`,
      });
    }
    return options;
  }, [groups, groupsById, selectedGroupIds]);

  const personOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of activePeople) {
      seen.add(person.id);
      const meta = personMetaParts(person).join(" · ");
      options.push({
        value: person.id,
        label: meta ? `${person.displayName} · ${meta}` : person.displayName,
      });
    }
    for (const personId of selectedPersonIds) {
      if (seen.has(personId)) continue;
      seen.add(personId);
      const known = peopleById.get(personId);
      if (known) {
        const meta = personMetaParts(known).join(" · ");
        options.push({
          value: personId,
          label: meta ? `${known.displayName} · ${meta}` : known.displayName,
        });
      } else {
        options.push({
          value: personId,
          label: `Person ${personId}`,
        });
      }
    }
    return options;
  }, [activePeople, peopleById, selectedPersonIds]);

  const selectionSummary = useMemo(() => {
    const allSelectedGroupsHydrated = selectedGroupIds.every((groupId) => {
      const group = groupsById.get(groupId);
      return group !== undefined && Array.isArray(group.members);
    });
    if (allSelectedGroupsHydrated) {
      const ids = new Set<string>(selectedPersonIds);
      for (const groupId of selectedGroupIds) {
        const group = groupsById.get(groupId);
        if (!group?.members) continue;
        for (const member of group.members) {
          if (member.active) ids.add(member.personId);
        }
      }
      const count = ids.size;
      return `Selected audience (${count} ${count === 1 ? "person" : "people"})`;
    }
    const parts: string[] = [];
    if (selectedGroupIds.length > 0) {
      parts.push(`${selectedGroupIds.length} ${selectedGroupIds.length === 1 ? "group" : "groups"}`);
    }
    if (selectedPersonIds.length > 0) {
      parts.push(`${selectedPersonIds.length} ${selectedPersonIds.length === 1 ? "person" : "people"}`);
    }
    return `Selected audience (${parts.join(" · ")})`;
  }, [groupsById, selectedGroupIds, selectedPersonIds]);

  const hasSelections = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;
  const showPeopleServerSearch = Boolean(
    onPeopleSearchChange && (peopleHasMultiplePages || peopleHasMore || peopleSearchQuery.length > 0),
  );
  const peopleBusy = isLoading || peopleLoading;
  const allowSelectAllPeople = !peopleBusy && !peopleError && !peopleHasMore && peopleSearchQuery.trim() === "";

  return (
    <ContentStack>
      {showGroups && (
        <TightStack>
          <MultiSelector
            label={groupsLabel}
            description={groupsDescription}
            placeholder={isLoading ? "Loading groups" : "Select groups"}
            options={groupOptions}
            value={[...selectedGroupIds]}
            onChange={onGroupsChange}
            hasSearch
            searchPlaceholder="Search groups"
            hasClear
            emptyText="No audience groups yet"
            emptySearchText="No matching groups"
            isOptional
            isLoading={isLoading}
            isDisabled={isDisabled}
            renderOption={(option: MultiSelectorOptionData) => {
              const group = groupsById.get(option.value);
              if (!group) return option.label;
              return (
                <TightStack>
                  <Text>{group.name}</Text>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {group.memberCount} {group.memberCount === 1 ? "member" : "members"}
                    {group.description ? ` · ${group.description}` : ""}
                  </Text>
                </TightStack>
              );
            }}
          />
          {groupsError && (
            <Banner
              status="error"
              role="alert"
              title={groupsError}
              endContent={
                onRetryGroups ? (
                  <Button type="button" label="Retry" variant="secondary" onClick={onRetryGroups} />
                ) : undefined
              }
            />
          )}
          {groupsHasMore && onLoadMoreGroups && (
            <Actions>
              <Button
                type="button"
                label="Load more groups"
                variant="ghost"
                isLoading={groupsLoadingMore}
                isDisabled={isDisabled}
                onClick={onLoadMoreGroups}
              />
            </Actions>
          )}
        </TightStack>
      )}

      <TightStack>
        {showPeopleServerSearch && onPeopleSearchChange && (
          <TextInput
            label="Search directory people"
            isOptional
            type="search"
            startIcon="search"
            hasClear
            placeholder="Search directory by name, email, or department"
            value={peopleSearchQuery}
            isDisabled={isDisabled}
            onChange={onPeopleSearchChange}
          />
        )}
        <MultiSelector
          label={peopleLabel}
          description={peopleDescription}
          placeholder={peopleBusy ? "Loading people" : "Select people"}
          options={personOptions}
          value={[...selectedPersonIds]}
          onChange={onPeopleChange}
          hasSearch
          searchPlaceholder="Search by name, email, or department"
          hasClear
          hasSelectAll={allowSelectAllPeople}
          selectAllLabel="Select all active people"
          emptyText={
            peopleSearchQuery.trim()
              ? "No matching active people"
              : "No active people in the directory yet"
          }
          emptySearchText="No matching people"
          isOptional
          isLoading={peopleBusy}
          isDisabled={isDisabled}
          renderOption={(option: MultiSelectorOptionData) => {
            const person = peopleById.get(option.value);
            if (!person) return option.label;
            const meta = personMetaParts(person).join(" · ");
            return (
              <TightStack>
                <Text>{person.displayName}</Text>
                {meta && (
                  <Text type="supporting" color="secondary">
                    {meta}
                  </Text>
                )}
                {person.activeWorkspaceExclusion && (
                  <LifecycleText
                    kind="policy_acknowledgement"
                    state="excluded"
                    detail={person.activeWorkspaceExclusion.reason}
                    size="supporting"
                  />
                )}
              </TightStack>
            );
          }}
        />
        {peopleError && (
          <Banner
            status="error"
            role="alert"
            title={peopleError}
            endContent={
              onRetryPeople ? (
                <Button type="button" label="Retry" variant="secondary" onClick={onRetryPeople} />
              ) : undefined
            }
          />
        )}
        {peopleHasMore && onLoadMorePeople && (
          <Actions>
            <Button
              type="button"
              label="Load more people"
              variant="ghost"
              isLoading={peopleLoadingMore}
              isDisabled={isDisabled}
              onClick={onLoadMorePeople}
            />
          </Actions>
        )}
      </TightStack>

      {hasSelections && (
        <TightStack>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {selectionSummary}
          </Text>
          <TokenList aria-label="Selected audience">
            {selectedGroupIds.map((groupId) => {
              const group = groupsById.get(groupId);
              const label = group ? `Group: ${group.name}` : `Group ${groupId}`;
              return (
                <Token
                  key={`group:${groupId}`}
                  label={label}
                  isDisabled={isDisabled}
                  onRemove={() => onGroupsChange(selectedGroupIds.filter((id) => id !== groupId))}
                />
              );
            })}
            {selectedPersonIds.map((personId) => {
              const person = peopleById.get(personId);
              const label = person ? person.displayName : `Person ${personId}`;
              return (
                <Token
                  key={`person:${personId}`}
                  label={label}
                  isDisabled={isDisabled}
                  onRemove={() => onPeopleChange(selectedPersonIds.filter((id) => id !== personId))}
                />
              );
            })}
          </TokenList>
        </TightStack>
      )}
    </ContentStack>
  );
}
