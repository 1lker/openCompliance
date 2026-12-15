import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, PageFailure, Rows, RowSummary } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  confirmRemoval,
  removalText,
  withdrawConfirmation,
  type OffboardingItem,
  type OffboardingRecord,
} from "./offboardingTransport";
import { rememberLeaver } from "./queries";

type Opened = { kind: "confirm"; item: OffboardingItem } | { kind: "withdraw"; item: OffboardingItem };

export function OffboardingStatus({ entry, detail }: { entry: OffboardingRecord | OffboardingItem; detail?: string }) {
  const checklist = "items" in entry ? entry.items.some((item) => item.kind === "checklist") : entry.kind === "checklist";
  return <LifecycleText kind={checklist ? "offboarding_checklist" : "offboarding"} state={entry.state} detail={detail} />;
}

function confirmLabel(item: OffboardingItem) {
  if (item.kind === "checklist") return "Confirm completion";
  return item.kind === "shared_account" ? "Confirm rotation" : "Confirm removal";
}

function todayUtc(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

function itemName(item: OffboardingItem): string {
  return item.targetName ? `${item.name} · ${item.targetName}` : item.name;
}

/** What proves the removal, or what is missing, in a few words for the end of an item's line. */
function proof(item: OffboardingItem): ReactNode[] {
  const { confirmation } = item;
  switch (item.evidence) {
    case "observed":
      return [item.observedAt
        ? <Fragment key="seen">No active account at <DateText value={item.observedAt} withTime /></Fragment>
        : "No active account"];
    case "confirmed":
      return confirmation ? [
        <Fragment key="removed">{item.kind === "checklist" ? "Completed" : "Removed"} <DateText value={confirmation.removedOn} /></Fragment>,
        `Confirmed by ${personFact(confirmation.confirmedBy)}`,
        ...(confirmation.reference ? [`Ref. ${confirmation.reference}`] : []),
      ] : ["Confirmed"];
    case "still_active":
      return [item.lastActiveAt
        ? <Fragment key="active">Still active at <DateText value={item.lastActiveAt} withTime /></Fragment>
        : "Still active"];
    default:
      if (item.kind === "checklist") return ["Awaiting completion"];
      return [item.kind === "connector"
        ? "Not verified: no complete run lists this person yet"
        : item.kind === "shared_account" ? "Credentials not confirmed rotated" : "Removal not confirmed"];
  }
}

const KIND_LABEL: Record<OffboardingItem["kind"], string> = {
  checklist: "Checklist item",
  connector: "Connected",
  system: "Tracked by hand",
  shared_account: "Shared account",
};

/**
 * A leaver over the Leavers tab (DESIGN.md section 1.2, peek): the end date and the deadline, then every system their
 * access must be removed from, overdue first, each with its proof: the connector run that found no active account, or
 * the member who confirmed the removal and their reference. A system nothing proves yet can be confirmed by hand; a
 * wrong confirmation is withdrawn.
 */
export default function LeaverPeek({
  access,
  record,
  removalDays,
  checklistConfigured,
  loading,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onScopeError,
}: {
  access: WorkspaceAccess;
  record: OffboardingRecord | undefined;
  removalDays: number | undefined;
  checklistConfigured: boolean;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  onScopeError: (failure: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [removedOn, setRemovedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [error, setError] = useState("");
  const close = () => { setOpened(null); setError(""); };

  const fail = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      setOpened(null);
      onScopeError(failure);
      return;
    }
    const code = apiErrorCode(failure);
    const task = opened?.item.kind === "checklist";
    if (code === "offboarding_removal_date_invalid") {
      setError("Enter a day from 2000 up to today.");
    } else if (code === "offboarding_self_confirmation") {
      setError(`The person who left cannot confirm their own ${task ? "offboarding" : "removal"}. Ask someone else.`);
    } else if (code === "offboarding_already_confirmed") {
      setError(`Someone already confirmed this ${task ? "item" : "removal"}. Refresh to see it.`);
    } else if (isNotFoundError(failure)) {
      setError(`This ${task ? "item" : "system"} no longer applies to the leaver. Refresh and try again.`);
    } else {
      setError(fallback);
    }
  };

  const confirm = useMutation({
    mutationFn: ({ item, signal }: { item: OffboardingItem; signal: AbortSignal }) => {
      if (!record) throw new Error("No leaver");
      return confirmRemoval(access, record.id,
        { itemKey: item.key, removedOn: removedOn ?? todayUtc(), reference: reference.trim() }, withRequestTimeout(signal));
    },
    onSuccess: (saved, { item }) => {
      rememberLeaver(queryClient, access, saved);
      toast.done(item.kind === "checklist" ? "Completion confirmed." : item.kind === "shared_account" ? "Rotation confirmed." : "Removal confirmed.");
      close();
    },
    onError: (failure, { item }) => fail(failure, item.kind === "checklist" ? "Could not confirm the item. Try again." : "Could not confirm the removal. Try again."),
  });
  const withdraw = useMutation({
    mutationFn: ({ confirmationId, signal }: { confirmationId: string; signal: AbortSignal }) => {
      if (!record) throw new Error("No leaver");
      return withdrawConfirmation(access, record.id, confirmationId, withRequestTimeout(signal));
    },
    onSuccess: (saved) => {
      rememberLeaver(queryClient, access, saved);
      toast.done("Confirmation withdrawn.");
      close();
    },
    onError: (failure) => fail(failure, "Could not withdraw the confirmation. Try again."),
  });

  const order: Record<OffboardingItem["state"], number> = { overdue: 0, open: 1, late: 2, on_time: 3 };
  const hasChecklist = record?.items.some((item) => item.kind === "checklist");
  const items = record ? [...record.items].sort((a, b) => order[a.state] - order[b.state]) : [];

  return (
    <>
      <PeekPanel
        title={record?.person.displayName ?? "Leaver"}
        subtitle={record ? [record.person.email, record.person.department].filter(Boolean).join(" · ") || removalText(record) : undefined}
        isOpen={opened === null}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={record?.id}
      >
        {loading ? (
          <RegionSkeleton label="Loading leaver" rows={4} />
        ) : !record ? (
          <PageFailure kind="denied" title="This leaver is not on this page of the list."
            description="Change the period or state, or clear the filters." />
        ) : (
          <>
            <ContentStack>
              <Facts placement="peek">
                <MetadataListItem label={hasChecklist ? "Offboarding" : "Access removal"}>
                  <OffboardingStatus entry={record} detail={removalText(record)} />
                </MetadataListItem>
                <MetadataListItem label="Left">
                  <DateText value={record.leftOn} />
                </MetadataListItem>
                {items.some((item) => item.kind !== "checklist") && <MetadataListItem label="Remove access by">
                  <Text>
                    <DateText value={record.deadlineOn} />
                    {removalDays !== undefined && ` · ${removalDays === 0 ? "the end date" : removalDays === 1 ? "1 day after" : `${removalDays} days after`}`}
                  </Text>
                </MetadataListItem>}
                <MetadataListItem label="Recorded">
                  <Text>{record.reason}</Text>
                </MetadataListItem>
              </Facts>
            </ContentStack>
            <PeekBlock title={`${hasChecklist ? "Offboarding items" : "Systems"} (${items.length})`}>
              {items.length === 0 ? (
                <Text color="secondary">
                  {checklistConfigured
                    ? "No items apply to this departure. Checklist items only apply to new departures."
                    : "No system applies yet. Connect a system with a leaver check, or add the systems you remove access from by hand under Systems & deadline."}
                </Text>
              ) : (
                <Rows aria-label={hasChecklist ? "Offboarding items" : "Systems"}>
                  {items.map((item) => {
                    const removed = item.state === "on_time" || item.state === "late";
                    const canConfirm = !removed && !item.confirmation;
                    const actions = item.confirmation
                      ? [{ label: "Withdraw confirmation", onClick: () => { setError(""); setOpened({ kind: "withdraw", item }); } }]
                      : canConfirm
                        ? [{
                          label: confirmLabel(item),
                          onClick: () => {
                            setError("");
                            setRemovedOn(todayUtc());
                            setReference("");
                            setOpened({ kind: "confirm", item });
                          },
                        }]
                        : [];
                    return (
                      <RowSummary
                        key={item.key}
                        title={<Text><bdi>{itemName(item)}</bdi></Text>}
                        status={<OffboardingStatus entry={item} />}
                        meta={<InlineFacts items={item.kind === "checklist"
                          ? [`Owner ${personFact(item.owner)}`, <Fragment key="due">Due <DateText value={item.deadlineOn} /></Fragment>,
                            item.ownerEligible ? null : "Owner no longer eligible", item.evidenceRequired ? "Evidence required" : "Evidence optional", ...proof(item)]
                          : [KIND_LABEL[item.kind], ...proof(item)]} />}
                        menu={actions.length > 0
                          ? <MoreMenu alignment="end" label={`Actions for ${itemName(item)}`} items={actions} />
                          : undefined}
                        keepsMenuSlot
                      />
                    );
                  })}
                </Rows>
              )}
            </PeekBlock>
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "confirm" ? opened.item : null}>
        {(item) => (
          <FormDialog
            title={item.kind === "checklist" ? "Confirm completion" : item.kind === "shared_account" ? "Confirm credentials rotated" : "Confirm access removed"}
            subtitle={`${record?.person.displayName ?? ""} · ${itemName(item)}`}
            onClose={close}
            onSubmit={() => confirm.mutate({ item, signal: new AbortController().signal })}
            submitLabel={confirmLabel(item)}
            isSubmitting={confirm.isPending}
            disabledReason={!removedOn ? item.kind === "checklist" ? "Enter the completion date." : "Enter the day access was removed."
              : (item.kind !== "checklist" || item.evidenceRequired) && !reference.trim() ? "Enter a ticket, a link or another reference."
                : reference.trim().length > 300 ? "Keep the reference to 300 characters." : undefined}
            error={error || undefined}
          >
            <DateField
              label={item.kind === "checklist" ? "Completed on" : item.kind === "shared_account" ? "Rotated on" : "Removed on"}
              value={removedOn}
              onChange={setRemovedOn}
              isDisabled={confirm.isPending}
            />
            <TextInput
              label={item.kind === "checklist" && !item.evidenceRequired ? "Reference (optional)" : "Reference"}
              description="The ticket, change or screenshot that shows it, so an auditor can find it."
              placeholder="For example IT-1042"
              value={reference}
              onChange={setReference}
              isDisabled={confirm.isPending}
            />
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.item : null}>
        {(item) => (
          <ConfirmDialog
            title="Withdraw confirmation?"
            description={`The confirmation for ${itemName(item)} stays on record but no longer counts. The ${item.kind === "checklist" ? "item" : "removal"} is open again.`}
            actionLabel="Withdraw confirmation"
            actionVariant="destructive"
            isBusy={withdraw.isPending}
            error={error || undefined}
            onClose={close}
            onConfirm={() => item.confirmation
              && withdraw.mutate({ confirmationId: item.confirmation.id, signal: new AbortController().signal })}
          />
        )}
      </OverlayPresence>
    </>
  );
}
