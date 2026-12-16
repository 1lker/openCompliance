import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { memberLabel } from "../people/personRecord";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FoldedRows, ListRow, Rows } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { Notice } from "../ui/states";
import {
  listHandoverOwners, type HandedOverItem, type HandoverAssignment, type MemberRow, type OwnedKind, type OwnedWorkGroup,
  type OwnedWorkItem, type SkippedHandoverItem,
} from "./transport";

/** What the handover leads to once it is saved. */
export type HandoverPurpose = "deactivate" | "role";

const GROUP_TITLES: Record<OwnedKind, string> = {
  control: "Controls",
  risk: "Risks",
  evidence_request: "Evidence requests",
  remediation_task: "Remediation tasks",
  corrective_action: "Corrective actions",
  policy: "Policies",
};

const OWNER_LABELS: Record<OwnedKind, string> = {
  control: "New control owner",
  risk: "New risk owner",
  evidence_request: "New evidence request assignee",
  remediation_task: "New remediation task owner",
  corrective_action: "New corrective action owner",
  policy: "New policy owner",
};

const ITEM_NOUNS: Record<OwnedKind, readonly [one: string, many: string]> = {
  control: ["control", "controls"],
  risk: ["risk", "risks"],
  evidence_request: ["evidence request", "evidence requests"],
  remediation_task: ["remediation task", "remediation tasks"],
  corrective_action: ["corrective action", "corrective actions"],
  policy: ["policy", "policies"],
};

const KINDS = Object.keys(GROUP_TITLES) as OwnedKind[];

/** Why an item stayed with its owner, as the end of "1 item was not handed over: …". */
const SKIP_CAUSES: Record<SkippedHandoverItem["reason"], string> = {
  owner_deactivated: "a new owner was deactivated",
  owner_not_allowed: "the new owner may not own it",
  not_owned: "it changed hands",
};

function count(total: number, [one, many]: readonly [string, string]): string {
  return `${total} ${total === 1 ? one : many}`;
}

export type HandoverInput = { reason: string; assignments: HandoverAssignment[] };

/** What a handover that could not make its deactivation or role change moved and left, as the server answered it. */
export type HandoverWaiting = { handedOver: readonly HandedOverItem[]; skipped: readonly SkippedHandoverItem[] };

/** "Controls (3) and risks (1) were handed over.", or nothing when no group moved. */
function movedSentence(handedOver: readonly HandedOverItem[]): string {
  const groups = KINDS.flatMap((kind) => {
    const total = handedOver.filter((item) => item.kind === kind).length;
    return total > 0 ? [`${GROUP_TITLES[kind]} (${total})`] : [];
  }).map((group, index) => (index === 0 ? group : group.toLowerCase()));
  return groups.length > 0 ? `${new Intl.ListFormat("en", { type: "conjunction" }).format(groups)} were handed over.` : "";
}

/** One sentence for each reason an item stayed: "1 item was not handed over: a new owner was deactivated." */
function leftSentences(skipped: readonly SkippedHandoverItem[]): string[] {
  return (Object.keys(SKIP_CAUSES) as SkippedHandoverItem["reason"][]).flatMap((reason) => {
    const total = skipped.filter((item) => item.reason === reason).length;
    return total > 0 ? [`${total === 1 ? "1 item was" : `${total} items were`} not handed over: ${SKIP_CAUSES[reason]}.`] : [];
  });
}

/** A group's own owner choice is kept under its kind, an item's under the kind and the item, so the two never collide. */
const itemSlot = (kind: OwnedKind, item: OwnedWorkItem) => `${kind}/${item.parentId ?? ""}/${item.id}`;

/**
 * Hands a member's owned work to new owners before they are deactivated or change role (DESIGN.md pattern 5, the
 * form drawer of 1.6, with the member picker of pattern 9). Each group of work lists its items and takes one new owner
 * from the members the server says may own that kind. An administrator can give one item an owner of its own: a
 * quiet ghost action on the item's row (shown on hover and focus, as `ListRow` shows a row's one action) reveals that
 * item's picker under it, and the same action takes the item back to its group. An item's own owner wins over its
 * group's. A group, or part of one, left without a new owner is allowed only by ticking the explicit choice to leave
 * it without an active owner; those items then show their owner as having left or as no longer an operator. A new
 * owner who was deactivated after being chosen stays named in the field, which says so, until someone else is chosen.
 */
export default function HandoverDrawer({
  access,
  member,
  purpose,
  groups,
  deactivatedOwners,
  waiting,
  busy,
  error,
  onClose,
  onSubmit,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  member: MemberRow;
  purpose: HandoverPurpose;
  /** The groups left to hand over: only those with items, in the order the API lists them. None once everything moved. */
  groups: readonly OwnedWorkGroup[];
  /** New owners the server found deactivated when the handover was saved. */
  deactivatedOwners: ReadonlySet<string>;
  /** What the last save moved and left when it could not make the deactivation or role change. */
  waiting?: HandoverWaiting;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (input: HandoverInput) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  // The new owner chosen for a group or an item, and the owners the server returned to each field.
  const [owners, setOwners] = useState<Record<string, string>>({});
  const [returned, setReturned] = useState<Record<string, ReadonlySet<string>>>({});
  // The items whose own owner field is showing.
  const [choosing, setChoosing] = useState<ReadonlySet<string>>(() => new Set());
  const [leaveRest, setLeaveRest] = useState(false);
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const isChosen = (slot: string) => {
    const owner = owners[slot];
    return owner !== undefined && owner !== "" && (returned[slot]?.has(owner) ?? false) && !deactivatedOwners.has(owner);
  };
  const isDeparted = (slot: string) => deactivatedOwners.has(owners[slot] ?? "");
  const plan = groups.map((group) => {
    const items = group.items.map((item) => ({ item, slot: itemSlot(group.kind, item) }));
    const ownItems = items.filter(({ slot }) => isChosen(slot));
    const own = isChosen(group.kind);
    const gone = isDeparted(group.kind);
    return {
      group, items, ownItems, own, gone,
      itemGone: items.some(({ slot }) => isDeparted(slot)),
      // What no choice covers: not the group's, and not an item's own.
      left: own || gone ? 0 : Math.max(0, group.total - ownItems.length),
    };
  });
  const departed = plan.some(({ gone, itemGone }) => gone || itemGone);
  const leftCount = plan.reduce((sum, { left }) => sum + left, 0);
  const handingOver = plan.some(({ own, ownItems }) => own || ownItems.length > 0);
  const trimmedReason = trimProgramText(reason);
  const reasonError = !handingOver
    ? ""
    : !trimmedReason || trimmedReason.includes("\0")
      ? "Enter the reason for the handover."
      : codePointLength(trimmedReason) > TEXT_MAX
        ? "Use up to 2,000 characters."
        : "";
  const disabledReason = departed
    ? "Choose another new owner where the one chosen was deactivated."
    : leftCount > 0 && !leaveRest
      ? "Choose a new owner for each group, or leave the rest without an active owner."
      : undefined;
  const name = memberLabel(member);
  const submitLabel = purpose === "deactivate"
    ? handingOver ? "Hand over and deactivate" : "Deactivate member"
    : handingOver ? "Hand over and change role" : "Change role";
  const isDirty = plan.some(({ group, items }) => owners[group.kind] || items.some(({ slot }) => owners[slot]))
    || (groups.length > 0 && (leaveRest || reason !== ""));

  function submit() {
    setSubmitted(true);
    if (busy || disabledReason || reasonError) return;
    onSubmit({
      reason: trimmedReason,
      assignments: [
        ...plan.filter(({ own }) => own).map(({ group }) => ({ kind: group.kind, ownerMemberId: owners[group.kind] ?? "" })),
        ...plan.flatMap(({ group, ownItems }) => ownItems.map(({ item, slot }) => ({
          kind: group.kind, id: item.id, ...(item.parentId ? { parentId: item.parentId } : {}), ownerMemberId: owners[slot] ?? "",
        }))),
      ],
    });
  }

  function chooseOwner(slot: string, memberId: string) {
    setOwners((current) => ({ ...current, [slot]: memberId }));
  }

  /** Shows an item's own owner field, or takes the item back to its group: the field goes and so does its choice. */
  function toggleOwnOwner(slot: string) {
    if (!choosing.has(slot)) {
      setChoosing((current) => new Set(current).add(slot));
      return;
    }
    setChoosing((current) => {
      const next = new Set(current);
      next.delete(slot);
      return next;
    });
    setOwners((current) => {
      const next = { ...current };
      delete next[slot];
      return next;
    });
  }

  function ownerPicker(slot: string, kind: OwnedKind, label: string) {
    return (
      <PersonPicker
        access={access}
        readPage={(prefix, signal) => listHandoverOwners(member.memberId, kind, prefix, signal)}
        pageKey={`handover-owners:${member.memberId}:${kind}`}
        label={label}
        value={owners[slot] ?? ""}
        onChange={(memberId) => chooseOwner(slot, memberId)}
        onReturnedIdsChange={(ids) => setReturned((current) => ({ ...current, [slot]: ids }))}
        disabledMemberReason={(memberId) => (memberId === member.memberId ? "Owns this work now" : undefined)}
        onAuthFailure={onAuthFailure}
        isOptional
        isDisabled={busy}
        status={isDeparted(slot) ? { type: "error", message: "Deactivated after being chosen. Choose another owner." } : undefined}
      />
    );
  }

  const moved = waiting ? movedSentence(waiting.handedOver) : "";
  return (
    <FormDrawer
      title={`Hand over ${name}'s work`}
      subtitle={purpose === "deactivate" ? "Before deactivating" : "Before the role change"}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      disabledReason={disabledReason}
    >
      {waiting && !error && (
        <Notice
          status="warning"
          title={purpose === "deactivate" ? `${name} is still active.` : `${name} keeps their current role.`}
          description={[moved, ...(groups.length > 0 ? leftSentences(waiting.skipped) : [])].filter(Boolean).join(" ") || undefined}
        />
      )}
      {groups.length === 0 && <Text color="secondary">Nothing is left to hand over.</Text>}
      {plan.map(({ group, items, itemGone }) => {
        const more = group.total - group.items.length;
        return (
          <FormSection key={group.kind} title={GROUP_TITLES[group.kind]}>
            {ownerPicker(group.kind, group.kind, OWNER_LABELS[group.kind])}
            <FoldedRows
              key={itemGone ? "open" : "folded"}
              defaultIsOpen={itemGone}
              label={count(group.total, ITEM_NOUNS[group.kind])}
            >
              <Rows aria-label={GROUP_TITLES[group.kind]}>
                {items.map(({ item, slot }) => (
                  <ListRow
                    key={slot}
                    title={item.title}
                    meta={item.detail ?? undefined}
                    menu={(
                      <Button
                        label={choosing.has(slot) ? "Use group owner" : "Choose owner"}
                        aria-label={`${choosing.has(slot) ? "Use group owner" : "Choose owner"} for ${item.title}`}
                        variant="ghost"
                        isDisabled={busy}
                        onClick={() => toggleOwnOwner(slot)}
                      />
                    )}
                    body={choosing.has(slot) ? ownerPicker(slot, group.kind, `New owner of ${item.title}`) : undefined}
                  />
                ))}
                {more > 0 && <ListRow title={`${count(more, ITEM_NOUNS[group.kind])} more`} />}
              </Rows>
            </FoldedRows>
          </FormSection>
        );
      })}
      {(leftCount > 0 || handingOver) && (
        <FormSection title="Confirmation">
      {leftCount > 0 && (
        <CheckboxInput
          label={`Leave ${count(leftCount, ["item", "items"])} without an active owner`}
          value={leaveRest}
          isDisabled={busy}
          onChange={setLeaveRest}
        />
      )}
      {handingOver && (
        <TextArea
          label="Reason"
          value={reason}
          onChange={setReason}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
        </FormSection>
      )}
    </FormDrawer>
  );
}
