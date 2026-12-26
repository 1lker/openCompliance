import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { findListRecords, LIST_RECORD_PREFIX, type FoundListRecord } from "../custom-lists/transport";
import { fieldLabel, matchKeyLabel, valueLabel } from "../custom-rules/conditions";
import { listMembers, memberRoles, type MemberRow } from "../members/transport";
import { listPeople, type RegisterPerson } from "../people-register/transport";
import { distinctContactEmail, memberLabel } from "../people/personRecord";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Facts, FormRow, PageFailure } from "../ui/layout";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { personName } from "../ui/Person";
import { describedItem, SearchPicker } from "../ui/pickers/SearchPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { meets, viewRequirements } from "../workspace-session/capabilities";
import {
  composeExternalPeopleRecord,
  EXTERNAL_PEOPLE_RECORD_SOURCES,
  MEMBER_PEOPLE_RECORD_SOURCE,
  MEMBER_RECORD_PREFIX,
  parseExternalPeopleRecord,
  LIST_RECORD_SOURCE,
  PERSON_RECORD_SOURCE,
} from "./peopleRecordSources";
import { STALE_TIME } from "../shared/queryTiming";

type PeopleRecordMode = "member" | "other";

function personOption(person: RegisterPerson) {
  return describedItem(person.id, personName(person), person.email ?? "");
}

function listRecordOption(record: FoundListRecord) {
  const named = record.name ?? record.email ?? record.recordKey;
  const detail = [record.email === named ? null : record.email, record.listName].filter(Boolean).join(" · ");
  return describedItem(record.recordId.slice(LIST_RECORD_PREFIX.length), named, detail);
}

/** All a list holds about somebody, to answer what a person asks about before it is erased. */
function ListRecordFacts({ record }: { record: FoundListRecord }) {
  const { t } = useTranslation("workspace-admin");
  const own = [
    { label: t("retention.source.listRecordId"), value: record.recordKey },
    { label: matchKeyLabel("name"), value: record.name },
    { label: matchKeyLabel("email"), value: record.email },
    { label: matchKeyLabel("serial_number"), value: record.serialNumber },
  ].filter(({ value }) => value !== null);
  const columns = Object.entries(record.fields).map(([name, value]) => ({
    label: fieldLabel("column", name),
    value: typeof value === "boolean" ? valueLabel("column", String(value), true) : value === null ? "" : String(value),
  }));
  return (
    <Facts aria-label={record.listName}
      items={[...own, ...columns].map(({ label, value }) => ({ label, value: value ? <bdi>{value}</bdi> : t("retention.source.listRecordNoValue") }))} />
  );
}

/** People who left and whose details are still here: a member's entry goes with the member's own record. */
async function searchFormerPeople(access: WorkspaceAccess, q: string, signal: AbortSignal) {
  const result = await listPeople(access, { q, page: 1, status: "left", overdue: false, group: null, erasable: true }, signal);
  return { items: result.people, hasMore: result.total > result.people.length };
}

async function listAllWorkspaceMembers(access: WorkspaceAccess, signal: AbortSignal): Promise<MemberRow[]> {
  const members: MemberRow[] = [];
  let after: string | null = null;
  do {
    const page = await listMembers(access, after, withRequestTimeout(signal));
    members.push(...page.members);
    after = page.nextAfter;
  } while (after !== null && !signal.aborted);
  return members;
}

/**
 * Shared target selector for `people_records`: offers `<PersonPicker>` for workspace members
 * (encoding `member:<memberId>`) and a structured plain-language source selector for directory,
 * HR, and code-host identities instead of exposing raw composite key schemas.
 */
export function PeopleRecordField({
  access,
  open,
  value,
  onChange,
  onBlur,
  status,
  isDisabled = false,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  onBlur?: () => void;
  status?: { type: "error"; message: string };
  isDisabled?: boolean;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { t: people } = useTranslation("people");
  const peopleRequires = viewRequirements.people?.requires;
  const canReadPeople = peopleRequires !== undefined && meets(access, peopleRequires);
  const [person, setPerson] = useState<RegisterPerson | null>(null);
  const [listRecord, setListRecord] = useState<FoundListRecord | null>(null);
  const membersRequires = viewRequirements.members?.requires;
  const canReadMembers = membersRequires !== undefined && meets(access, membersRequires);
  const canReadAssignmentMembers = meets(access, "contribution:own_controls");
  const canPickMember = canReadMembers || canReadAssignmentMembers;

  const trimmed = value.trim();
  const initialMode: PeopleRecordMode = !canPickMember
    ? "other"
    : trimmed !== "" && !trimmed.startsWith(MEMBER_RECORD_PREFIX)
      ? "other"
      : "member";

  const [mode, setMode] = useState<PeopleRecordMode>(initialMode);
  const [memberDraft, setMemberDraft] = useState(() => (
    trimmed.startsWith(MEMBER_RECORD_PREFIX) ? trimmed.slice(MEMBER_RECORD_PREFIX.length) : ""
  ));

  const membersQuery = useQuery({
    queryKey: ["members", ...sessionScopeKey(access), "people-record-picker"] as const,
    queryFn: ({ signal }) => listAllWorkspaceMembers(access, signal),
    enabled: open && mode === "member" && canReadMembers,
    staleTime: STALE_TIME.standard,
  });

  const includeManualMemberSource = !canReadMembers || membersQuery.isError;
  const externalSpecs = useMemo(
    () => (includeManualMemberSource
      ? [MEMBER_PEOPLE_RECORD_SOURCE, ...EXTERNAL_PEOPLE_RECORD_SOURCES]
      : EXTERNAL_PEOPLE_RECORD_SOURCES),
    [includeManualMemberSource],
  );
  const externalOptions = useMemo(
    () => externalSpecs.map((spec) => ({ value: spec.prefix, label: t(spec.labelKey) })),
    [externalSpecs, t],
  );

  const [externalDraft, setExternalDraft] = useState(() => parseExternalPeopleRecord(value, externalSpecs));
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      const currentTrimmed = value.trim();
      setMode(
        !canPickMember
          ? "other"
          : currentTrimmed !== "" && !currentTrimmed.startsWith(MEMBER_RECORD_PREFIX)
            ? "other"
            : "member",
      );
      setMemberDraft(
        currentTrimmed.startsWith(MEMBER_RECORD_PREFIX)
          ? currentTrimmed.slice(MEMBER_RECORD_PREFIX.length)
          : "",
      );
      setExternalDraft(parseExternalPeopleRecord(currentTrimmed, externalSpecs));
    }
    wasOpenRef.current = open;
  }, [canPickMember, externalSpecs, open, value]);

  useEffect(() => {
    if (membersQuery.error instanceof ControlScopeError) {
      onAccessChange?.();
    } else if (isAuthError(membersQuery.error)) {
      onAccessChange?.(membersQuery.error);
    }
  }, [membersQuery.error, onAccessChange]);

  const memberOptions: PickerPerson[] = useMemo(() => {
    return (membersQuery.data ?? [])
      .map((member): PickerPerson => {
        const roleText = member.role ? memberRoles[member.role] : t("retention.people.deactivated");
        const detail = [roleText, distinctContactEmail(member.displayName, member.contactEmail)].filter(Boolean).join(" · ");
        return {
          memberId: member.memberId,
          displayName: memberLabel(member),
          detail: detail || undefined,
          disabledReason: member.tombstonedAt ? t("retention.people.deleted") : undefined,
        };
      })
      .sort((a, b) => a.displayName.localeCompare(b.displayName));
  }, [membersQuery.data, t]);

  const matchedSpec = externalSpecs.find((item) => item.prefix === externalDraft.prefix);
  const activeSpec = matchedSpec ?? externalSpecs[0]!;
  const activeFirst = matchedSpec ? externalDraft.first : "";
  const activeSecond = matchedSpec ? externalDraft.second : "";

  const firstEmpty = !activeFirst.trim();
  const secondEmpty = !activeSecond.trim();
  const overflowOnSecond = !firstEmpty && !secondEmpty && activeSecond.trim().length > activeFirst.trim().length;
  const firstStatus = status && (firstEmpty || (!secondEmpty && !overflowOnSecond)) ? status : undefined;
  const secondStatus = status && (!firstEmpty && (secondEmpty || overflowOnSecond)) ? status : undefined;

  function selectMember(memberId: string) {
    setMemberDraft(memberId);
    onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "");
  }

  function updateExternal(next: { prefix: string; first: string; second: string }) {
    setExternalDraft(next);
    const spec = externalSpecs.find((item) => item.prefix === next.prefix) ?? externalSpecs[0]!;
    onChange(composeExternalPeopleRecord(spec, next.first, next.second));
  }

  return (
    <>
      {canPickMember && (
        <RadioList
          label={t("retention.people.target")}
          value={mode}
          onChange={(next) => {
            const nextMode: PeopleRecordMode = next === "other" ? "other" : "member";
            if (nextMode === mode) return;
            setMode(nextMode);
            if (nextMode === "member") {
              onChange(memberDraft ? `${MEMBER_RECORD_PREFIX}${memberDraft}` : "");
            } else {
              onChange(composeExternalPeopleRecord(activeSpec, activeFirst, activeSecond));
            }
          }}
          isDisabled={isDisabled}
        >
          <RadioListItem value="member" label={t("retention.people.member")} />
          <RadioListItem value="other" label={t("retention.people.other")} />
        </RadioList>
      )}

      {mode === "member" && canPickMember ? (
        canReadMembers ? (
          membersQuery.isPending ? (
            <RegionSkeleton label={t("retention.people.loading")} rows={2} />
          ) : membersQuery.isError ? (
            canReadAssignmentMembers ? (
              <PersonPicker
                access={access}
                role="operator"
                onAuthFailure={(failure) => onAccessChange?.(failure)}
                label={t("retention.people.member")}
                labelTooltip={t("retention.people.otherHint")}
                value={memberDraft}
                onChange={selectMember}
                status={status}
                isDisabled={isDisabled}
              />
            ) : (
              <PageFailure
                kind="load"
                title={t("retention.people.loadFailed")}
                description={t("retention.people.retryHint")}
                action={(
                  <Button
                    label={t("retention.people.retry")}
                    variant="secondary"
                    isDisabled={isDisabled}
                    onClick={() => void membersQuery.refetch()}
                  />
                )}
              />
            )
          ) : (
            <PersonPicker
              label={t("retention.people.member")}
              people={memberOptions}
              value={memberDraft}
              onChange={selectMember}
              status={status}
              isDisabled={isDisabled}
            />
          )
        ) : (
          <PersonPicker
            access={access}
            role="operator"
            onAuthFailure={(failure) => onAccessChange?.(failure)}
            label={t("retention.people.member")}
            labelTooltip={t("retention.people.otherHint")}
            value={memberDraft}
            onChange={selectMember}
            status={status}
            isDisabled={isDisabled}
          />
        )
      ) : (
        <>
          <Selector
            label={t("retention.people.source")}
            options={externalOptions}
            value={activeSpec.prefix}
            onChange={(next) => {
              if (!next) return;
              updateExternal({ prefix: next, first: "", second: "" });
            }}
            isDisabled={isDisabled}
          />
          {activeSpec.prefix === PERSON_RECORD_SOURCE && canReadPeople ? (
            <SearchPicker<RegisterPerson>
              access={access}
              label={t("retention.source.person")}
              value={!activeFirst ? null
                : person?.id === activeFirst ? personOption(person)
                  : describedItem(activeFirst, `${t("retention.source.personId")} ${activeFirst}`, "")}
              toItem={personOption}
              onChange={(next) => {
                setPerson(next);
                updateExternal({ prefix: activeSpec.prefix, first: next?.id ?? "", second: "" });
              }}
              onAccessError={(failure) => onAccessChange?.(isAuthError(failure) ? failure : undefined)}
              search={searchFormerPeople}
              status={status}
              isDisabled={isDisabled}
              words={{
                placeholder: people("managerDialog.searchByNameOrEmail"), emptyList: t("retention.source.personNone"),
                noMatch: people("managerDialog.noMatchingPeople"), moreMatch: people("managerDialog.narrowYourSearchToSeeMorePeople"),
                moreOnOpen: people("managerDialog.searchToFindMorePeople"), loadFailed: people("managerDialog.couldNotLoadPeople"),
              }}
            />
          ) : activeSpec.prefix === LIST_RECORD_SOURCE ? (<>
            <SearchPicker<FoundListRecord>
              access={access}
              label={t("retention.source.listRecord")}
              value={!activeFirst ? null
                : listRecord?.recordId === LIST_RECORD_PREFIX + activeFirst ? listRecordOption(listRecord)
                  : describedItem(activeFirst, `${t("retention.source.listRecordId")} ${activeFirst}`, "")}
              toItem={listRecordOption}
              onChange={(next) => {
                setListRecord(next);
                updateExternal({ prefix: activeSpec.prefix, first: next?.recordId.slice(LIST_RECORD_PREFIX.length) ?? "", second: "" });
              }}
              onAccessError={(failure) => onAccessChange?.(isAuthError(failure) ? failure : undefined)}
              search={findListRecords}
              status={status}
              isDisabled={isDisabled}
              words={{
                placeholder: t("retention.source.listRecordSearch"), emptyList: t("retention.source.listRecordEmpty"),
                noMatch: t("retention.source.listRecordNone"), moreMatch: t("retention.source.listRecordMore"),
                moreOnOpen: t("retention.source.listRecordMore"), loadFailed: t("retention.source.listRecordFailed"),
              }}
            />
            {listRecord?.recordId === LIST_RECORD_PREFIX + activeFirst && <ListRecordFacts record={listRecord} />}
          </>
          ) : activeSpec.secondLabelKey ? (
            <FormRow>
              <TextInput
                label={t(activeSpec.firstLabelKey)}
                placeholder={t(activeSpec.firstPlaceholderKey)}
                inputMode={activeSpec.firstInputMode}
                value={activeFirst}
                onChange={(first) => updateExternal({ prefix: activeSpec.prefix, first, second: activeSecond })}
                onBlur={onBlur}
                status={firstStatus}
                isDisabled={isDisabled}
                autoComplete="off"
                hasSpellCheck={false}
              />
              <TextInput
                label={t(activeSpec.secondLabelKey)}
                placeholder={activeSpec.secondPlaceholderKey ? t(activeSpec.secondPlaceholderKey) : undefined}
                inputMode={activeSpec.secondInputMode}
                value={activeSecond}
                onChange={(second) => updateExternal({ prefix: activeSpec.prefix, first: activeFirst, second })}
                onBlur={onBlur}
                status={secondStatus}
                isDisabled={isDisabled}
                autoComplete="off"
                hasSpellCheck={false}
              />
            </FormRow>
          ) : (
            <TextInput
              label={t(activeSpec.firstLabelKey)}
              placeholder={t(activeSpec.firstPlaceholderKey)}
              inputMode={activeSpec.firstInputMode}
              value={activeFirst}
              onChange={(first) => updateExternal({ prefix: activeSpec.prefix, first, second: "" })}
              onBlur={onBlur}
              status={status}
              isDisabled={isDisabled}
              autoComplete="off"
              hasSpellCheck={false}
            />
          )}
        </>
      )}
    </>
  );
}
