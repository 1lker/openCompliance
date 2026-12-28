import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { formatNumber, i18n } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { memberLabel, otherWorkSentence } from "./memberText";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FoldedRows, ListRow, Rows } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { Notice } from "../ui/states";
import {
  listHandoverOwners, type HandedOverItem, type HandoverAssignment, type MemberRow, type OtherOwnedWork, type OwnedKind,
  type OwnedWorkGroup, type OwnedWorkItem, type SkippedHandoverItem,
} from "./transport";

/** What the handover leads to once it is saved. */
export type HandoverPurpose = "deactivate" | "role";

const KINDS: readonly OwnedKind[] = [
  "control", "risk", "evidence_request", "remediation_task", "corrective_action", "policy",
];
const SKIP_CAUSES: readonly SkippedHandoverItem["reason"][] = ["owner_deactivated", "owner_not_allowed", "not_owned"];

function itemCount(kind: OwnedKind, count: number) {
  return translate(`members.handover.items.${kind}`, { count, value: formatInlineCount(count) });
}

export type HandoverInput = { reason: string; assignments: HandoverAssignment[] };

/** What a handover that could not make its deactivation or role change moved and left, as the server answered it. */
export type HandoverWaiting = { handedOver: readonly HandedOverItem[]; skipped: readonly SkippedHandoverItem[] };

/** "Controls (3) and risks (1) were handed over.", or nothing when no group moved. */
function movedSentence(handedOver: readonly HandedOverItem[]): string {
  const groups = KINDS.flatMap((kind) => {
    const total = handedOver.filter((item) => item.kind === kind).length;
    const group = translate(`members.handover.group.${kind}`);
    return total > 0 ? [translate("members.handover.groupCount", { group, value: formatInlineCount(total) })] : [];
  }).map((group, index) => (index === 0 ? group : group.toLocaleLowerCase(i18n.language)));
  if (!groups.length) return "";
  return translate("members.handover.moved", {
    list: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(groups),
  });
}

/** One sentence for each reason an item stayed: "1 item was not handed over: a new owner was deactivated." */
function leftSentences(skipped: readonly SkippedHandoverItem[]): string[] {
  return SKIP_CAUSES.flatMap((reason) => {
    const count = skipped.filter((item) => item.reason === reason).length;
    return count > 0 ? [translate("members.handover.left", {
      count, value: formatInlineCount(count), reason: translate(`members.handover.skipped.${reason}`),
    })] : [];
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
  otherWork,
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
  /** What a leaving member owns that this handover does not move. */
  otherWork: readonly OtherOwnedWork[];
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
  const { t } = useTranslation("workspace-admin");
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
      ? t("members.handover.reasonRequired")
      : codePointLength(trimmedReason) > TEXT_MAX
        ? t("members.handover.reasonTooLong", { limit: formatNumber(TEXT_MAX) })
        : "";
  const mustChoose = leftCount > 0 && !leaveRest;
  const name = memberLabel(member);
  const submitLabel = purpose === "deactivate"
    ? handingOver ? t("members.handover.deactivate") : t("members.deactivateMember")
    : handingOver ? t("members.handover.changeRole") : t("members.changeRole");
  const isDirty = plan.some(({ group, items }) => owners[group.kind] || items.some(({ slot }) => owners[slot]))
    || (groups.length > 0 && (leaveRest || reason !== ""));

  function submit() {
    setSubmitted(true);
    if (busy || departed || mustChoose || reasonError) return;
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
        disabledMemberReason={(memberId) => (memberId === member.memberId ? t("members.handover.currentOwner") : undefined)}
        onAuthFailure={onAuthFailure}
        isOptional
        isDisabled={busy}
        status={isDeparted(slot) ? { type: "error", message: t("members.handover.deactivated") } : undefined}
      />
    );
  }

  const others = purpose === "deactivate" ? otherWorkSentence(otherWork) : "";
  const moved = waiting ? movedSentence(waiting.handedOver) : "";
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("members.handover.title", { name })}
      subtitle={purpose === "deactivate" ? t("members.handover.beforeDeactivate") : t("members.handover.beforeChange")}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      {waiting && !error && (
        <Notice
          status="warning"
          title={purpose === "deactivate" ? t("members.handover.active", { name }) : t("members.handover.keptRole", { name })}
          description={[moved, ...(groups.length > 0 ? leftSentences(waiting.skipped) : [])].filter(Boolean).join(" ") || undefined}
        />
      )}
      {groups.length === 0 && <Text color="secondary">{t("members.handover.empty")}</Text>}
      {plan.map(({ group, items, itemGone }) => {
        const more = group.total - group.items.length;
        return (
          <FormSection key={group.kind} title={t(`members.handover.group.${group.kind}`)}>
            {ownerPicker(group.kind, group.kind, t(`members.handover.owner.${group.kind}`))}
            {group.kind === "remediation_task" && <Text color="secondary">{t("myWork.ownerSeesFinding")}</Text>}
            <FoldedRows
              key={itemGone ? "open" : "folded"}
              defaultIsOpen={itemGone}
              label={itemCount(group.kind, group.total)}
            >
              <Rows aria-label={t(`members.handover.group.${group.kind}`)}>
                {items.map(({ item, slot }) => (
                  <ListRow
                    key={slot}
                    title={item.title}
                    meta={item.detail ?? undefined}
                    menu={(
                      <Button
                        label={choosing.has(slot) ? t("members.handover.useGroup") : t("members.handover.choose")}
                        aria-label={t(choosing.has(slot) ? "members.handover.useGroupFor" : "members.handover.chooseFor", { title: item.title })}
                        variant="ghost"
                        isDisabled={busy}
                        onClick={() => toggleOwnOwner(slot)}
                      />
                    )}
                    body={choosing.has(slot) ? ownerPicker(slot, group.kind, t("members.handover.newOwner", { title: item.title })) : undefined}
                  />
                ))}
                {more > 0 && <ListRow title={t("members.handover.more", { items: itemCount(group.kind, more) })} />}
              </Rows>
            </FoldedRows>
          </FormSection>
        );
      })}
      {others && <Text color="secondary">{others}</Text>}
      {(leftCount > 0 || handingOver) && (
        <FormSection title={t("confirmation")}>
      {leftCount > 0 && (
        <CheckboxInput
          label={t("members.handover.leave", { count: leftCount, value: formatInlineCount(leftCount) })} status={submitted && mustChoose ? { type: "error", message: t("members.handover.chooseOrLeave") } : undefined}
          value={leaveRest}
          isDisabled={busy}
          onChange={setLeaveRest}
        />
      )}
      {handingOver && (
        <TextArea
          label={t("members.handover.reason")}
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
