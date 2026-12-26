import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector, type MultiSelectorOptionData } from "@astryxdesign/core/MultiSelector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useMemo } from "react";
import { roleLabels } from "../people-register/personLabels";
import { Actions, ContentStack, PageFailure, TightStack, TokenList } from "../ui/layout";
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
  /** Opens the form for a new group; absent where the picker only chooses. */
  onNewGroup?: () => void;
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
  groupsDescription?: string;
  isLoading?: boolean;
  isDisabled?: boolean;
};

function personRoleTag(person: AudiencePersonSummary): string | null {
  if (person.memberRole) return roleLabels[person.memberRole];
  if (person.memberRole === null) return translate("ack.directoryPerson");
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
  onNewGroup,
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
  groupsDescription,
  isLoading = false,
  isDisabled = false,
}: AudiencePickerProps) {
  const { t } = useTranslation("policies-risks-checks");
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
        label: t("ack.groupMembers", { name: group.name, count: group.memberCount, value: formatInlineCount(group.memberCount) }),
      });
    }
    for (const groupId of selectedGroupIds) {
      if (seen.has(groupId)) continue;
      seen.add(groupId);
      const known = groupsById.get(groupId);
      options.push({
        value: groupId,
        label: known
          ? t("ack.groupMembers", { name: known.name, count: known.memberCount, value: formatInlineCount(known.memberCount) })
          : t("ack.groupId", { id: groupId }),
      });
    }
    return options;
  }, [groups, groupsById, selectedGroupIds, t]);

  const personOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of activePeople) {
      seen.add(person.id);
      const meta = personMetaParts(person).join(" · ");
      options.push({
        value: person.id,
        label: meta ? t("ack.personMeta", { name: person.displayName, meta }) : person.displayName,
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
          label: meta ? t("ack.personMeta", { name: known.displayName, meta }) : known.displayName,
        });
      } else {
        options.push({
          value: personId,
          label: t("ack.personId", { id: personId }),
        });
      }
    }
    return options;
  }, [activePeople, peopleById, selectedPersonIds, t]);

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
      return t("ack.selectedPeople", { count, value: formatInlineCount(count) });
    }
    const parts: string[] = [];
    if (selectedGroupIds.length > 0) {
      parts.push(t("ack.groupCount", { count: selectedGroupIds.length, value: formatInlineCount(selectedGroupIds.length) }));
    }
    if (selectedPersonIds.length > 0) {
      parts.push(t("ack.peopleCount", { count: selectedPersonIds.length, value: formatInlineCount(selectedPersonIds.length) }));
    }
    return t("ack.selected", { summary: parts.join(" · ") });
  }, [groupsById, selectedGroupIds, selectedPersonIds, t]);

  const hasSelections = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;
  const showPeopleServerSearch = Boolean(
    onPeopleSearchChange && (peopleHasMultiplePages || peopleHasMore || peopleSearchQuery.length > 0),
  );
  const peopleBusy = isLoading || peopleLoading;
  const allowSelectAllPeople = !peopleBusy && !peopleError && !peopleHasMore && peopleSearchQuery.trim() === "";

  // An auditor or a penetration tester from outside owes the company no policy or training unless chosen by name.
  const ownPeople = activePeople.filter(({ memberRole }) => memberRole !== "reviewer" && memberRole !== "tester");
  const unselectedOwn = ownPeople.filter(({ id }) => !selectedPersonIds.includes(id));

  return (
    <ContentStack>
      <TightStack>
        <MultiSelector
          triggerDisplay="labels"
          label={t("ack.audienceGroups")}
          labelTooltip={groupsDescription ?? t("ack.audienceGroupsHint")}
          placeholder={isLoading ? t("ack.loadingGroups") : t("ack.selectGroups")}
          options={groupOptions}
          value={[...selectedGroupIds]}
          onChange={onGroupsChange}
          hasSearch
          searchPlaceholder={t("ack.searchGroups")}
          hasClear
          emptyText={t("ack.noAudienceGroups")}
          emptySearchText={t("ack.noMatchingGroups")}
          isLoading={isLoading}
          isDisabled={isDisabled}
          renderOption={(option: MultiSelectorOptionData) => {
            const group = groupsById.get(option.value);
            if (!group) return option.label;
            return (
              <TightStack>
                <Text>{group.name}</Text>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {t(group.description ? "ack.membersDescription" : "ack.memberCount", {
                    count: group.memberCount,
                    value: formatInlineCount(group.memberCount),
                    description: group.description,
                  })}
                </Text>
              </TightStack>
            );
          }}
        />
        {groupsError && (
          <PageFailure
            kind="load"
            title={groupsError}
            onRetry={onRetryGroups}
          />
        )}
        {(onNewGroup || (groupsHasMore && onLoadMoreGroups)) && (
          <Actions>
            {onNewGroup && (
              <Button type="button" label={t("ack.newAudienceGroup")} variant="ghost" isDisabled={isLoading || isDisabled} onClick={onNewGroup} />
            )}
            {groupsHasMore && onLoadMoreGroups && (
              <Button
                type="button"
                label={t("ack.loadMoreGroups")}
                variant="ghost"
                isLoading={groupsLoadingMore}
                isDisabled={isDisabled}
                onClick={onLoadMoreGroups}
              />
            )}
          </Actions>
        )}
      </TightStack>

      <TightStack>
        {showPeopleServerSearch && onPeopleSearchChange && (
          <TextInput
            label={t("ack.searchDirectoryPeople")}
            isOptional
            type="search"
            startIcon="search"
            hasClear
            placeholder={t("ack.searchDirectoryHint")}
            value={peopleSearchQuery}
            isDisabled={isDisabled}
            onChange={onPeopleSearchChange}
          />
        )}
        <MultiSelector
          triggerDisplay="labels"
          label={t("ack.people")}
          labelTooltip={t("ack.addDirectly")}
          placeholder={peopleBusy ? t("ack.loadingPeople") : t("ack.selectPeople")}
          options={personOptions}
          value={[...selectedPersonIds]}
          onChange={onPeopleChange}
          hasSearch
          searchPlaceholder={t("ack.searchHint")}
          hasClear
          emptyText={
            peopleSearchQuery.trim()
              ? t("ack.noMatchingActive")
              : t("ack.noActivePeople")
          }
          emptySearchText={t("ack.noMatchingPeople")}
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
        {allowSelectAllPeople && ownPeople.length > 0 && (
          <Actions>
            <Button
              type="button"
              label={t("ack.selectAllActive")}
              variant="ghost"
              isDisabled={isDisabled || unselectedOwn.length === 0}
              onClick={() => onPeopleChange([...selectedPersonIds, ...unselectedOwn.map(({ id }) => id)])}
            />
            {ownPeople.length < activePeople.length && (
              <Text type="supporting" color="secondary">{t("ack.selectAllLeavesOut")}</Text>
            )}
          </Actions>
        )}
        {peopleError && (
          <PageFailure
            kind="load"
            title={peopleError}
            onRetry={onRetryPeople}
          />
        )}
        {peopleHasMore && onLoadMorePeople && (
          <Actions>
            <Button
              type="button"
              label={t("ack.loadMorePeople")}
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
          <TokenList aria-label={t("ack.selectedAudience")}>
            {selectedGroupIds.map((groupId) => {
              const group = groupsById.get(groupId);
              const label = group ? t("ack.groupNameLabel", { name: group.name }) : t("ack.groupId", { id: groupId });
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
              const label = person ? person.displayName : t("ack.personId", { id: personId });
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
