import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { AssignmentRole, ListAssignmentMembersQuery } from "../assignment-members/transport";
import { ASSIGNABLE_OPERATOR_CAPABILITY, ASSIGNABLE_OPERATOR_REACH, ASSIGNABLE_ROLES } from "../controls/evidenceRequestRoles";
import { memberLabel } from "../people/personRecord";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FoldedRows, ListRow, Region, Rows } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { HandoverAssignment, MemberRow, OwnedKind, OwnedWorkGroup } from "./transport";

/** What the handover leads to once it is saved. */
export type HandoverPurpose = "deactivate" | "role";

const GROUP_TITLES: Record<OwnedKind, string> = {
  control: "Controls",
  risk: "Risks",
  evidence_request: "Evidence requests",
  remediation_task: "Remediation tasks",
};

const OWNER_LABELS: Record<OwnedKind, string> = {
  control: "New control owner",
  risk: "New risk owner",
  evidence_request: "New evidence request assignee",
  remediation_task: "New remediation task owner",
};

type PickerSource = {
  capability?: ListAssignmentMembersQuery["capability"];
  reach?: ListAssignmentMembersQuery["reach"];
} & ({ role: AssignmentRole; roles?: never } | { roles: readonly AssignmentRole[]; role?: never });

/** The members the API lets own each kind: the same people each register's own owner picker offers. */
const PICKER_SOURCES: Record<OwnedKind, PickerSource> = {
  control: { role: "operator", capability: "contribution", reach: "own_controls" },
  risk: { role: "operator" },
  evidence_request: { roles: ASSIGNABLE_ROLES, capability: ASSIGNABLE_OPERATOR_CAPABILITY, reach: ASSIGNABLE_OPERATOR_REACH },
  remediation_task: { role: "operator", capability: ASSIGNABLE_OPERATOR_CAPABILITY, reach: ASSIGNABLE_OPERATOR_REACH },
};

const ITEM_NOUNS: Record<OwnedKind, readonly [one: string, many: string]> = {
  control: ["control", "controls"],
  risk: ["risk", "risks"],
  evidence_request: ["evidence request", "evidence requests"],
  remediation_task: ["remediation task", "remediation tasks"],
};

function count(total: number, [one, many]: readonly [string, string]): string {
  return `${total} ${total === 1 ? one : many}`;
}

export type HandoverInput = { reason: string; assignments: HandoverAssignment[] };

/**
 * Hands a member's owned work to new owners before they are deactivated or change role (DESIGN.md pattern 5, the
 * form drawer of 1.6). Each group of work lists its items and takes one new owner from the members who may own that
 * kind. A group left without a new owner is allowed only by ticking the explicit choice to leave it without an active
 * owner; those items then show their owner as having left or as no longer an operator.
 */
export default function HandoverDrawer({
  access,
  member,
  purpose,
  groups,
  busy,
  error,
  onClose,
  onSubmit,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  member: MemberRow;
  purpose: HandoverPurpose;
  /** The groups to hand over: only those with items, in the order the API lists them. */
  groups: readonly OwnedWorkGroup[];
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (input: HandoverInput) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [owners, setOwners] = useState<Partial<Record<OwnedKind, string>>>({});
  const [returned, setReturned] = useState<Partial<Record<OwnedKind, ReadonlySet<string>>>>({});
  const [leaveRest, setLeaveRest] = useState(false);
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const chosen = groups.filter((group) => {
    const owner = owners[group.kind];
    return owner !== undefined && owner !== "" && (returned[group.kind]?.has(owner) ?? false);
  });
  const left = groups.filter((group) => !chosen.includes(group));
  const leftCount = left.reduce((sum, group) => sum + group.total, 0);
  const trimmedReason = trimProgramText(reason);
  const reasonError = chosen.length === 0
    ? ""
    : !trimmedReason || trimmedReason.includes("\0")
      ? "Enter the reason for the handover."
      : codePointLength(trimmedReason) > TEXT_MAX
        ? "Use up to 2,000 characters."
        : "";
  const disabledReason = left.length > 0 && !leaveRest
    ? "Choose a new owner for each group, or leave the rest without an active owner."
    : undefined;
  const name = memberLabel(member);
  const submitLabel = purpose === "deactivate"
    ? chosen.length > 0 ? "Hand over and deactivate" : "Deactivate member"
    : chosen.length > 0 ? "Hand over and change role" : "Change role";

  function submit() {
    setSubmitted(true);
    if (busy || disabledReason || reasonError) return;
    onSubmit({
      reason: trimmedReason,
      assignments: chosen.flatMap((group) => {
        const ownerMemberId = owners[group.kind];
        return ownerMemberId ? [{ kind: group.kind, ownerMemberId }] : [];
      }),
    });
  }

  return (
    <FormDrawer
      title={`Hand over ${name}'s work`}
      subtitle={purpose === "deactivate" ? "Before deactivating" : "Before the role change"}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={Object.values(owners).some(Boolean) || leaveRest || reason !== ""}
      error={error || undefined}
      disabledReason={disabledReason}
    >
      {groups.map((group) => {
        const source = PICKER_SOURCES[group.kind];
        const more = group.total - group.items.length;
        return (
          <Region key={group.kind} title={GROUP_TITLES[group.kind]} level={3}>
            <PersonPicker
              {...source}
              access={access}
              label={OWNER_LABELS[group.kind]}
              value={owners[group.kind] ?? ""}
              onChange={(memberId) => setOwners((current) => ({ ...current, [group.kind]: memberId }))}
              onReturnedIdsChange={(ids) => setReturned((current) => ({ ...current, [group.kind]: ids }))}
              disabledMemberReason={(memberId) => (memberId === member.memberId ? "Owns this work now" : undefined)}
              onAuthFailure={onAuthFailure}
              isOptional
              isDisabled={busy}
            />
            <FoldedRows label={count(group.total, ITEM_NOUNS[group.kind])}>
              <Rows aria-label={GROUP_TITLES[group.kind]}>
                {group.items.map((item) => (
                  <ListRow key={`${item.parentId ?? ""}:${item.id}`} title={item.title} meta={item.detail ?? undefined} />
                ))}
                {more > 0 && <ListRow title={`${count(more, ITEM_NOUNS[group.kind])} more`} />}
              </Rows>
            </FoldedRows>
          </Region>
        );
      })}
      {left.length > 0 && (
        <CheckboxInput
          label={`Leave ${count(leftCount, ["item", "items"])} without an active owner`}
          value={leaveRest}
          isDisabled={busy}
          onChange={setLeaveRest}
        />
      )}
      {chosen.length > 0 && (
        <TextArea
          label="Reason"
          value={reason}
          onChange={setReason}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDrawer>
  );
}
