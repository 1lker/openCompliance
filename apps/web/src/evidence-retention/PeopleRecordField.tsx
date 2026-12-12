import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listMembers, memberRoles, type MemberRow } from "../members/transport";
import { memberLabel } from "../people/personRecord";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { FormRow, PageFailure } from "../ui/layout";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { meets, viewRequirements } from "../workspace-session/capabilities";

type PeopleRecordMode = "member" | "other";

const MEMBER_RECORD_PREFIX = "member:";

type ExternalSourceSpec = {
  prefix: string;
  label: string;
  firstLabel: string;
  firstPlaceholder: string;
  secondLabel?: string;
  secondPlaceholder?: string;
};

const EXTERNAL_SOURCES: readonly ExternalSourceSpec[] = [
  {
    prefix: "google_admin",
    label: "Google Workspace admin",
    firstLabel: "User ID",
    firstPlaceholder: "user-1",
  },
  {
    prefix: "hr_roster",
    label: "HR roster",
    firstLabel: "Provider",
    firstPlaceholder: "bamboohr",
  },
  {
    prefix: "azure_devops_identity",
    label: "Azure DevOps user",
    firstLabel: "User key",
    firstPlaceholder: "user-key",
  },
  {
    prefix: "azure_devops_pr_author",
    label: "Azure DevOps pull request author",
    firstLabel: "Repository",
    firstPlaceholder: "org/repo",
    secondLabel: "Pull request number",
    secondPlaceholder: "42",
  },
  {
    prefix: "bitbucket_identity",
    label: "Bitbucket Cloud user",
    firstLabel: "Account UUID",
    firstPlaceholder: "account-uuid",
  },
  {
    prefix: "gitlab_identity",
    label: "GitLab user",
    firstLabel: "Project",
    firstPlaceholder: "group/project",
    secondLabel: "User",
    secondPlaceholder: "username",
  },
  {
    prefix: "gitlab_mr_author",
    label: "GitLab merge request author",
    firstLabel: "Project",
    firstPlaceholder: "group/project",
    secondLabel: "Merge request number",
    secondPlaceholder: "18",
  },
  {
    prefix: "gitlab_retrospective_approval",
    label: "GitLab retrospective approval",
    firstLabel: "Project",
    firstPlaceholder: "group/project",
    secondLabel: "Merge request number",
    secondPlaceholder: "18",
  },
];

const MEMBER_SOURCE_SPEC: ExternalSourceSpec = {
  prefix: "member",
  label: "Workspace member",
  firstLabel: "Member ID",
  firstPlaceholder: "member-id",
};

function parseExternalRecord(
  raw: string,
  specs: readonly ExternalSourceSpec[],
): { prefix: string; first: string; second: string } {
  const trimmed = raw.trim();
  const firstColon = trimmed.indexOf(":");
  if (firstColon > 0) {
    const prefix = trimmed.slice(0, firstColon);
    const rest = trimmed.slice(firstColon + 1);
    const spec = specs.find((item) => item.prefix === prefix);
    if (spec) {
      if (spec.secondLabel) {
        const lastColon = rest.lastIndexOf(":");
        if (lastColon >= 0) {
          return { prefix, first: rest.slice(0, lastColon), second: rest.slice(lastColon + 1) };
        }
        return { prefix, first: rest, second: "" };
      }
      return { prefix, first: rest, second: "" };
    }
  }
  return { prefix: specs[0]!.prefix, first: "", second: "" };
}

function composeExternalRecord(spec: ExternalSourceSpec, first: string, second: string): string {
  const left = first.trim();
  if (!spec.secondLabel) {
    return left ? `${spec.prefix}:${left}` : "";
  }
  const right = second.trim();
  return left && right ? `${spec.prefix}:${left}:${right}` : "";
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
  const membersRequires = viewRequirements.members?.requires;
  const canReadMembers = membersRequires !== undefined && meets(access, membersRequires);
  const canReadAssignmentMembers = meets(access, "contribution:own_controls");
  const canPickMember = canReadMembers || canReadAssignmentMembers;

  const externalSpecs = useMemo(
    () => (canPickMember ? EXTERNAL_SOURCES : [MEMBER_SOURCE_SPEC, ...EXTERNAL_SOURCES]),
    [canPickMember],
  );
  const externalOptions = useMemo(
    () => externalSpecs.map((spec) => ({ value: spec.prefix, label: spec.label })),
    [externalSpecs],
  );

  const trimmed = value.trim();
  const initialMode: PeopleRecordMode = !canPickMember
    ? "other"
    : trimmed !== "" && !trimmed.startsWith(MEMBER_RECORD_PREFIX)
      ? "other"
      : "member";

  const [mode, setMode] = useState<PeopleRecordMode>(initialMode);
  const [externalDraft, setExternalDraft] = useState(() => parseExternalRecord(value, externalSpecs));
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
      setExternalDraft(parseExternalRecord(currentTrimmed, externalSpecs));
    }
    wasOpenRef.current = open;
  }, [canPickMember, externalSpecs, open, value]);

  const membersQuery = useQuery({
    queryKey: ["members", ...sessionScopeKey(access), "people-record-picker"] as const,
    queryFn: ({ signal }) => listAllWorkspaceMembers(access, signal),
    enabled: open && mode === "member" && canReadMembers,
    staleTime: 60_000,
  });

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
        const roleText = member.role ? memberRoles[member.role] : "Deactivated";
        const detail = [roleText, member.contactEmail].filter(Boolean).join(" · ");
        return {
          memberId: member.memberId,
          displayName: memberLabel(member),
          detail: detail || undefined,
          disabledReason: member.tombstonedAt ? "Already deleted" : undefined,
        };
      })
      .sort((a, b) => a.displayName.localeCompare(b.displayName));
  }, [membersQuery.data]);

  const selectedMemberId = trimmed.startsWith(MEMBER_RECORD_PREFIX)
    ? trimmed.slice(MEMBER_RECORD_PREFIX.length)
    : "";

  const activeSpec = externalSpecs.find((item) => item.prefix === externalDraft.prefix) ?? externalSpecs[0]!;

  function updateExternal(next: { prefix: string; first: string; second: string }) {
    setExternalDraft(next);
    const spec = externalSpecs.find((item) => item.prefix === next.prefix) ?? externalSpecs[0]!;
    onChange(composeExternalRecord(spec, next.first, next.second));
  }

  return (
    <>
      {canPickMember && (
        <RadioList
          label="People record target"
          value={mode}
          onChange={(next) => {
            const nextMode: PeopleRecordMode = next === "other" ? "other" : "member";
            setMode(nextMode);
            if (nextMode === "member") {
              if (trimmed !== "" && !trimmed.startsWith(MEMBER_RECORD_PREFIX)) {
                onChange("");
              }
            } else {
              const composed = composeExternalRecord(activeSpec, externalDraft.first, externalDraft.second);
              onChange(composed);
            }
          }}
          isDisabled={isDisabled}
        >
          <RadioListItem value="member" label="Workspace member" />
          <RadioListItem value="other" label="Directory, HR, or code-host account" />
        </RadioList>
      )}

      {mode === "member" && canPickMember ? (
        canReadMembers ? (
          membersQuery.isPending ? (
            <RegionSkeleton label="Loading workspace members" rows={2} />
          ) : membersQuery.isError ? (
            canReadAssignmentMembers ? (
              <PersonPicker
                access={access}
                role="operator"
                onAuthFailure={(failure) => onAccessChange?.(failure)}
                label="Workspace member"
                description="Switch to Directory, HR, or code-host account for deactivated members or external accounts."
                value={selectedMemberId}
                onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
                status={status}
                isDisabled={isDisabled}
              />
            ) : (
              <PageFailure
                kind="load"
                title="Workspace members could not be loaded"
                description="Try loading members again, or switch to Directory, HR, or code-host account."
                action={(
                  <Button
                    label="Retry"
                    variant="secondary"
                    isDisabled={isDisabled}
                    onClick={() => void membersQuery.refetch()}
                  />
                )}
              />
            )
          ) : (
            <PersonPicker
              label="Workspace member"
              people={memberOptions}
              value={selectedMemberId}
              onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
              status={status}
              isDisabled={isDisabled}
            />
          )
        ) : (
          <PersonPicker
            access={access}
            role="operator"
            onAuthFailure={(failure) => onAccessChange?.(failure)}
            label="Workspace member"
            description="Switch to Directory, HR, or code-host account for deactivated members or external accounts."
            value={selectedMemberId}
            onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
            status={status}
            isDisabled={isDisabled}
          />
        )
      ) : (
        <>
          <Selector
            label="Identity source"
            options={externalOptions}
            value={activeSpec.prefix}
            onChange={(next) => {
              if (!next) return;
              updateExternal({ prefix: next, first: "", second: "" });
            }}
            isDisabled={isDisabled}
          />
          {activeSpec.secondLabel ? (
            <FormRow>
              <TextInput
                label={activeSpec.firstLabel}
                placeholder={activeSpec.firstPlaceholder}
                value={externalDraft.first}
                onChange={(first) => updateExternal({ ...externalDraft, first })}
                onBlur={onBlur}
                status={!externalDraft.first.trim() ? status : undefined}
                isDisabled={isDisabled}
                autoComplete="off"
                hasSpellCheck={false}
              />
              <TextInput
                label={activeSpec.secondLabel}
                placeholder={activeSpec.secondPlaceholder}
                value={externalDraft.second}
                onChange={(second) => updateExternal({ ...externalDraft, second })}
                onBlur={onBlur}
                status={externalDraft.first.trim() && !externalDraft.second.trim() ? status : undefined}
                isDisabled={isDisabled}
                autoComplete="off"
                hasSpellCheck={false}
              />
            </FormRow>
          ) : (
            <TextInput
              label={activeSpec.firstLabel}
              placeholder={activeSpec.firstPlaceholder}
              value={externalDraft.first}
              onChange={(first) => updateExternal({ ...externalDraft, first })}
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
