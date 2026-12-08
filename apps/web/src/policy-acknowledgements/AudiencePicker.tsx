import { MultiSelector, type MultiSelectorOptionData } from "@astryxdesign/core/MultiSelector";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import { useMemo } from "react";
import { ContentStack, TightStack, TokenList } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { PolicyAudienceGroup, PolicyDirectoryPerson } from "./transport";

export type AudiencePickerProps = {
  groups: readonly PolicyAudienceGroup[];
  people: readonly PolicyDirectoryPerson[];
  selectedGroupIds: readonly string[];
  selectedPersonIds: readonly string[];
  onGroupsChange: (groupIds: string[]) => void;
  onPeopleChange: (personIds: string[]) => void;
  showGroups?: boolean;
  groupsLabel?: string;
  groupsDescription?: string;
  peopleLabel?: string;
  peopleDescription?: string;
  isLoading?: boolean;
  isDisabled?: boolean;
};

function personRoleTag(person: PolicyDirectoryPerson): string {
  if (person.memberRole === "participant") return "Participant";
  if (person.memberRole) return `Workspace ${person.memberRole}`;
  return "Directory person";
}

function personMetaParts(person: PolicyDirectoryPerson): string[] {
  return [
    person.email,
    person.department,
    personRoleTag(person),
  ].filter((part): part is string => Boolean(part && part.trim()));
}

/**
 * Multi-select audience picker for policy distribution (feature-scoped under policy-acknowledgements).
 * Allows selecting multiple audience groups and/or multiple directory people in one submit without
 * layout props or badges.
 */
export default function AudiencePicker({
  groups,
  people,
  selectedGroupIds,
  selectedPersonIds,
  onGroupsChange,
  onPeopleChange,
  showGroups = true,
  groupsLabel = "Audience groups",
  groupsDescription = "Everyone currently active in a selected group is included, and later joiners are added automatically.",
  peopleLabel = "People",
  peopleDescription = "Choose one or more individuals directly. Search by name, email, or department.",
  isLoading = false,
  isDisabled = false,
}: AudiencePickerProps) {
  const activePeople = useMemo(() => people.filter((person) => person.active), [people]);
  const groupsById = useMemo(() => new Map(groups.map((group) => [group.id, group])), [groups]);
  const peopleById = useMemo(() => new Map(people.map((person) => [person.id, person])), [people]);

  const groupOptions = useMemo(
    () =>
      groups.map((group) => ({
        value: group.id,
        label: `${group.name} (${group.memberCount} ${group.memberCount === 1 ? "member" : "members"})`,
      })),
    [groups],
  );

  const personOptions = useMemo(
    () =>
      activePeople.map((person) => {
        const meta = personMetaParts(person).join(" · ");
        return {
          value: person.id,
          label: meta ? `${person.displayName} · ${meta}` : person.displayName,
        };
      }),
    [activePeople],
  );

  const uniqueEstimatedCount = useMemo(() => {
    const ids = new Set<string>(selectedPersonIds);
    for (const groupId of selectedGroupIds) {
      const group = groupsById.get(groupId);
      if (!group) continue;
      for (const member of group.members) {
        if (member.active) ids.add(member.personId);
      }
    }
    return ids.size;
  }, [groupsById, selectedGroupIds, selectedPersonIds]);

  const hasSelections = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;

  return (
    <ContentStack>
      {showGroups && (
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
      )}

      <MultiSelector
        label={peopleLabel}
        description={peopleDescription}
        placeholder={isLoading ? "Loading people" : "Select people"}
        options={personOptions}
        value={[...selectedPersonIds]}
        onChange={onPeopleChange}
        hasSearch
        searchPlaceholder="Search by name, email, or department"
        hasClear
        hasSelectAll
        selectAllLabel="Select all active people"
        emptyText="No active people in the directory yet"
        emptySearchText="No matching people"
        isOptional
        isLoading={isLoading}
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

      {hasSelections && (
        <TightStack>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            Selected audience ({uniqueEstimatedCount} {uniqueEstimatedCount === 1 ? "person" : "people"})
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
