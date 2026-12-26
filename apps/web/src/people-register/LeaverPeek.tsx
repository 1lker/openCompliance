import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { engagementHref } from "../audit-engagements/helpers";
import { ControlScopeError } from "../controls/transport";
import { documentSearch } from "../evidence-documents/route";
import { acceptedFiles, formatBytes } from "../evidence-documents/transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { documentName } from "../shared/documentName";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { ContentStack, Facts, InlineFacts, ListRow, PageFailure, RowGroup, RowGroups, Rows, TightStack, Timeline, TimelineEntry } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { isRouteRestricted } from "../workspace-session/selectors";
import { meets } from "../workspace-session/capabilities";
import { PeopleStatus } from "./PeopleStatus";
import AddVendorsDrawer from "./AddVendorsDrawer";
import ConfirmRemovalsDrawer from "./ConfirmRemovalsDrawer";
import UndoDepartureDialog from "./UndoDepartureDialog";
import { contactLine } from "./PersonParts";
import { undoDepartureItem } from "./undoDepartureItem";
import {
  confirmRemoval,
  removalText,
  removeLeaverVendor,
  withdrawConfirmation,
  type OffboardingItem,
  type OffboardingRecord,
} from "./offboardingTransport";
import { accountsToCheck, removalsToRecord } from "./personSentence";
import { leaverVendorsQuery, peopleKeys, personRecordQuery, rememberLeaver } from "./queries";
import { REFERENCE_MAX } from "./constants";
import { personRecordHref } from "./route";
import { todayUtc } from "./today";
import { useProofDocument } from "./useProofDocument";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";
import { fileScanRefusal } from "../shared/fileScan";

/** The status of a refusal because the record changed in the meantime. */
const CONFLICT = 409;

type Opened = { kind: "confirm"; item: OffboardingItem } | { kind: "withdraw"; item: OffboardingItem };

export function OffboardingStatus({ entry, detail }: { entry: OffboardingRecord | OffboardingItem; detail?: string }) {
  const checklist = "items" in entry ? entry.items.some((item) => item.kind === "checklist") : entry.kind === "checklist";
  return <PeopleStatus kind={checklist ? "offboarding_checklist" : "offboarding"} state={entry.state} detail={detail} />;
}

function confirmLabel(item: OffboardingItem) {
  if (item.kind === "checklist") return translate("leaverPeek.confirmCompletion");
  return item.kind === "shared_account" ? translate("leaverPeek.confirmRotation") : translate("leaverPeek.confirmRemoval");
}

function itemName(item: OffboardingItem): string {
  return item.targetName ? translate("leaverPeek.itemName", { name: item.name, target: item.targetName }) : item.name;
}

/** What proves the removal, or what is missing, in a few words for the end of an item's line. */
function proof(item: OffboardingItem, linksDocuments: boolean): ReactNode[] {
  const { confirmation } = item;
  switch (item.evidence) {
    case "observed":
      return [item.observedAt
        ? <Fragment key="seen">{translate("leaverPeek.noActiveAccountAt")} <DateText value={item.observedAt} withTime /></Fragment>
        : translate("leaverPeek.noActiveAccount")];
    case "confirmed":
      return confirmation ? [
        <Fragment key="removed">{item.kind === "checklist" ? translate("leaverPeek.completed") : translate("leaverPeek.removed")} <DateText value={confirmation.removedOn} /></Fragment>,
        translate("leaverPeek.confirmedBy", { person: personFact(confirmation.confirmedBy) }),
        ...(confirmation.reference ? [translate("leaverPeek.referenceNumber", { reference: confirmation.reference })] : []),
        ...confirmation.documents.map((document) => (
          <Fragment key={`proof-${document.id}`}>
            {translate("leaverPeek.proof")}{" "}
            {linksDocuments
              ? <Link href={hrefForViewSearch(documentSearch(document.id))} color="inherit"><bdi>{documentName(document.title)}</bdi></Link>
              : <bdi>{documentName(document.title)}</bdi>}
          </Fragment>
        )),
      ] : [translate("leaverPeek.confirmed")];
    case "recorded":
      if (item.kind !== "service_account") return [];
      return [item.serviceAccountEnd === "revoked" ? translate("leaverPeek.revoked")
        : item.serviceAccountEnd === "expired" ? translate("leaverPeek.tokenExpired")
          : translate("leaverPeek.handedTo", { person: personFact(item.owner) })];
    case "still_active":
      return [item.lastActiveAt
        ? <Fragment key="active">{translate("leaverPeek.stillActiveAt")} <DateText value={item.lastActiveAt} withTime /></Fragment>
        : translate("leaverPeek.stillActive")];
    default:
      if (item.kind === "checklist") return [translate("leaverPeek.awaitingCompletion")];
      if (item.kind === "service_account") return [translate("leaverPeek.responsible", { person: personFact(item.owner) })];
      return [item.kind === "connector"
        ? translate("leaverPeek.unverifiedRemoval")
        : item.kind === "shared_account" ? translate("leaverPeek.credentialsNotConfirmedRotated") : translate("leaverPeek.removalNotConfirmed")];
  }
}

/** What kind of system an item is. A recorded vendor is tracked by hand too, but says where it comes from. */
function kindLabel(item: OffboardingItem): string {
  return item.vendorId === null ? KIND_LABEL[item.kind] : translate("leaverVendors.recordedVendor");
}

const KIND_LABEL: Record<OffboardingItem["kind"], string> = {
  get checklist() { return translate("leaverPeek.checklistItem"); },
  get connector() { return translate("leaverPeek.connected"); },
  get system() { return translate("leaverPeek.trackedByHand"); },
  get shared_account() { return translate("leaverPeek.sharedAccount"); },
  get service_account() { return translate("leaverPeek.serviceAccount"); },
};

/** The provider of a connected system, which its key starts with: `connector:<provider>/<rule>/<target>`. */
function providerOf({ kind, key }: OffboardingItem): string | null {
  return kind === "connector" ? /^connector:([^/]+)\//.exec(key)?.[1] ?? null : null;
}

/** A system's name and its account there. Beside connected systems, one tracked by hand gets the neutral mark, so the names line up. */
function ItemTitle({ item, scope, hasMark }: { item: OffboardingItem; scope: string | null; hasMark: boolean }) {
  const name = (
    <>
      <bdi>{item.name}</bdi>
      {scope && <Text as="span" color="secondary" weight="normal">{" · "}<bdi>{scope}</bdi></Text>}
    </>
  );
  return hasMark ? <Mark kind="connector" id={providerOf(item)} inline lazy>{name}</Mark> : name;
}

/**
 * A leaver over the Leavers tab (DESIGN.md section 1.2, peek): the end date and the deadline, then every system their
 * access must be removed from, grouped by state with overdue first, each with its
 * proof: the connector run that found no active account, or the member who confirmed the removal, their reference and the proof documents they attached. A system nothing
 * proves yet can be confirmed by hand, with a file as proof that is stored as an evidence document; a wrong
 * confirmation is withdrawn. A service account the leaver answered for ends on its own when it is revoked, expires
 * or is handed to another member, so it has no confirmation: its row says who answers for it or how it ended, and its
 * menu leads a member who may change it to the account in Settings > API tokens. `readOnly` is the record as an audit sample
 * shows it: nothing to confirm or withdraw.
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
  readOnly = false,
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
  readOnly?: boolean;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [removedOn, setRemovedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [error, setError] = useState("");
  const [undoing, setUndoing] = useState(false);
  const [confirmsSeveral, setConfirmsSeveral] = useState(false);
  const [addsVendors, setAddsVendors] = useState(false);
  const vendors = useQuery({ ...leaverVendorsQuery(access, record?.id ?? ""), enabled: !readOnly && record !== undefined });
  // The same accounts, counted the same way, as on the person's own page.
  const person = useQuery({ ...personRecordQuery(access, record?.person.id ?? ""), enabled: !readOnly && record !== undefined });
  const toCheck = person.data ? accountsToCheck(person.data) : 0;
  const removals = person.data ? removalsToRecord(person.data) : 0;
  const accountLines = person.isError ? [t("accountList.couldNotLoad")] : [
    ...(toCheck > 0 ? [t("personRecord.checkAccounts", { count: toCheck, value: inlineCount(toCheck) })] : []),
    ...(removals > 0 ? [t("personRecord.removalsOpen", { count: removals, value: inlineCount(removals) })] : []),
  ];
  const offered = readOnly ? 0 : vendors.data?.length ?? 0;
  const proofFile = useProofDocument(access, { isAsking: opened?.kind === "confirm", isAllowed: !readOnly });
  const { file, limits } = proofFile;
  const close = () => { setOpened(null); setError(""); proofFile.reset(); };
  const fileProblem = limits && proofFile.isTooLarge
    ? t("leaverPeek.proofTooLarge", { size: formatBytes(limits.maxBytes) })
    : undefined;

  /** The words of a refusal, or undefined when it ends the session's access and closes the form. */
  const failureText = (failure: unknown, fallback: string, closeForm: () => void) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      onScopeError(failure);
      closeAfterRefusal(failure, closeForm);
      return undefined;
    }
    const code = apiErrorCode(failure);
    const task = opened?.item.kind === "checklist";
    // The list changed under the panel: it reads the record and what is left to offer again.
    if (isNotFoundError(failure) || (failure instanceof ApiError && failure.status === CONFLICT)) {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.leavers(access) });
      if (record) void queryClient.invalidateQueries({ queryKey: peopleKeys.leaverVendors(access, record.id) });
    }
    if (code === "offboarding_removal_date_invalid") return t("leaverPeek.invalidDate");
    if (code === "offboarding_removal_before_start") return t("leaverPeek.beforeStart");
    if (code === "offboarding_self_confirmation") return t(task ? "leaverPeek.ownDeparture" : "leaverPeek.ownRemoval");
    if (code === "offboarding_already_confirmed") return t(task ? "leaverPeek.confirmedItem" : "leaverPeek.confirmedRemoval");
    if (code === "document_type_not_allowed" || code === "document_too_large") return t("leaverPeek.proofRefused");
    if (isNotFoundError(failure)) return t(task ? "leaverPeek.inapplicableItem" : "leaverPeek.inapplicableSystem");
    return fileScanRefusal(failure) ?? fallback;
  };
  const fail = (failure: unknown, fallback: string) => {
    const text = failureText(failure, fallback, () => setOpened(null));
    if (text) setError(text);
  };

  const confirm = useMutation({
    mutationFn: async ({ item, signal }: { item: OffboardingItem; signal: AbortSignal }) => {
      if (!record) throw new Error(t("leaverPeek.noLeaver"));
      const documentIds = await proofFile.store(
        t("leaverPeek.proofTitle", { person: record.person.displayName, item: itemName(item) }), signal);
      return confirmRemoval(access, record.id,
        { itemKey: item.key, removedOn: removedOn ?? todayUtc(), reference: reference.trim(), documentIds },
        withRequestTimeout(signal));
    },
    onSuccess: (saved, { item }) => {
      rememberLeaver(queryClient, access, saved);
      toast.done(item.kind === "checklist" ? t("leaverPeek.completionConfirmed") : item.kind === "shared_account" ? t("leaverPeek.rotationConfirmed") : t("leaverPeek.removalConfirmed"));
      close();
    },
    onError: (failure, { item }) => fail(failure, item.kind === "checklist" ? t("leaverPeek.couldNotConfirmTheItemTryAgain") : t("leaverPeek.couldNotConfirmTheRemovalTryAgain")),
  });
  const withdraw = useMutation({
    mutationFn: ({ confirmationId, signal }: { confirmationId: string; signal: AbortSignal }) => {
      if (!record) throw new Error(t("leaverPeek.noLeaver"));
      return withdrawConfirmation(access, record.id, confirmationId, withRequestTimeout(signal));
    },
    onSuccess: (saved) => {
      rememberLeaver(queryClient, access, saved);
      toast.done(t("leaverPeek.confirmationWithdrawn"));
      close();
    },
    onError: (failure) => fail(failure, t("leaverPeek.couldNotWithdrawTheConfirmationTryAgain")),
  });

  const takeOff = useMutation({
    mutationFn: ({ leaverId, vendorId }: { leaverId: string; vendorId: string }) =>
      removeLeaverVendor(access, leaverId, vendorId, withRequestTimeout()),
    onSuccess: (saved) => {
      rememberLeaver(queryClient, access, saved);
      void queryClient.invalidateQueries({ queryKey: peopleKeys.leaverVendors(access, saved.id) });
      toast.done(t("leaverVendors.takenOff"));
    },
    onError: (failure) => {
      const text = apiErrorCode(failure) === "offboarding_self_confirmation"
        ? t("leaverVendors.ownList")
        : failureText(failure, t("leaverVendors.takeOffFailed"), () => undefined);
      if (text) toast.failed(text);
    },
  });

  const order: Record<OffboardingItem["state"], number> = { overdue: 0, open: 1, late: 2, on_time: 3, nothing_to_check: 4 };
  const hasChecklist = record?.items.some((item) => item.kind === "checklist");
  const items = record ? [...record.items].sort((a, b) => order[a.state] - order[b.state]) : [];
  // Rows of one state stand under it once. A checklist item has its own group only where it words the state in its own way.
  const stateWord = (item: OffboardingItem) =>
    t(`status.${item.kind === "checklist" ? "offboarding_checklist" : "offboarding"}.${item.state}`);
  // The vendors left to offer are named only while the list has open work: nobody records that the person had no account there.
  const isSettled = items.length > 0 && items.every((item) => item.state === "on_time" || item.state === "late");
  const groups = new Map<string, OffboardingItem[]>();
  for (const item of items) {
    const key = `${item.state}:${stateWord(item)}`;
    groups.set(key, [...groups.get(key) ?? [], item]);
  }
  // What a person removes by hand and records with one ticket: a rotated credential or a checklist task says more.
  const removable = readOnly ? [] : items.filter((item) => (item.kind === "connector" || item.kind === "system")
    && item.state !== "on_time" && item.state !== "late" && !item.confirmation && item.evidence !== "still_active");
  const hasConnected = items.some((item) => item.kind === "connector");
  // Connected systems no complete run has listed this person in yet all carry one reason: it is said once above the
  // list instead of on every row, and a row keeps its own line only when it says something else.
  const unverified = items.filter((item) => item.kind === "connector" && item.evidence === "not_verified" && !item.confirmation);
  const sharedReason = unverified.length > 1;
  // A service account is handed over or revoked where tokens are, by a member who may change them.
  const canManageMembers = !readOnly && meets(access, "workspace_administration:workspace");
  const canOpenTokens = !readOnly && !isRouteRestricted(access, "api-tokens", false);

  const { showMissing, missingStatus } = useMissingInput(opened?.kind !== "confirm" ? null
    : !removedOn ? ["day", opened.item.kind === "checklist" ? t("leaverPeek.enterTheCompletionDate") : t("leaverPeek.enterTheDayAccessWasRemoved")]
      : (opened.item.kind !== "checklist" || opened.item.evidenceRequired) && !reference.trim() ? ["reference", t("leaverPeek.referenceRequired")]
        : reference.trim().length > REFERENCE_MAX ? ["reference", t("leaverPeek.keepTheReferenceTo300Characters")]
          : fileProblem ? ["file", fileProblem] : null, opened);
  return (
    <>
      <PeekPanel
        title={record?.person.displayName ?? t("leaverPeek.leaver")}
        subtitle={record ? contactLine(record.person) ?? removalText(record) : undefined}
        isOpen={opened === null && !confirmsSeveral && !addsVendors}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={record?.id}
        footer={removable.length > 1 ? (
          <Button variant="primary" label={t("leaverPeek.confirmSeveral")} onClick={() => setConfirmsSeveral(true)} />
        ) : undefined}
        headerEndContent={record?.undoable && !readOnly && (
          <MoreMenu label={t("leaverPeek.actions", { name: record.person.displayName })} alignment="end"
            items={[undoDepartureItem(access, record.appMembership, () => setUndoing(true))]} />
        )}
      >
        {loading ? (
          <RegionSkeleton label={t("leaverPeek.loadingLeaver")} rows={4} />
        ) : !record ? (
          <PageFailure kind="denied" title={t("leaverPeek.leaverMissing")}
            description={t("leaverPeek.changeFilters")} />
        ) : (
          <>
            <ContentStack>
              <Facts placement="peek">
                <MetadataListItem label={hasChecklist ? t("leaverPeek.offboarding") : t("leaverPeek.accessRemoval")}>
                  <OffboardingStatus entry={record} detail={removalText(record)} />
                </MetadataListItem>
                {accountLines.length > 0 && record && <MetadataListItem label={t("personRecord.accounts")}>
                  <TightStack>
                    {accountLines.map((line) => <Link key={line} href={personRecordHref(record.person.id)} color="inherit">{line}</Link>)}
                  </TightStack>
                </MetadataListItem>}
                <MetadataListItem label={t("leaverPeek.left")}>
                  <DateText value={record.leftOn} />
                </MetadataListItem>
                {record.appMembership && <MetadataListItem label={t("undoDeparture.appMembership")}>
                  {record.appMembership === "closed_with_departure" ? <Text>{t("undoDeparture.closed")}</Text>
                    : record.appMembership === "closed_since" ? <Text>{t("undoDeparture.closedSince")}</Text>
                    : canManageMembers
                      ? <Link href={workspaceHref("members", { q: record.person.email ?? record.person.displayName })} color="inherit">{t("undoDeparture.stillOpen")}</Link>
                      : <Text>{t("undoDeparture.stillOpen")}</Text>}
                </MetadataListItem>}
                {items.some((item) => item.kind !== "checklist") && <MetadataListItem label={t("leaverPeek.removeAccessBy")}>
                  <Text>
                    <DateText value={record.deadlineOn} />
                    {removalDays !== undefined && (removalDays === 0 ? t("leaverPeek.endDate") : t("leaverPeek.daysAfter", { count: removalDays, value: inlineCount(removalDays) }))}
                  </Text>
                </MetadataListItem>}
                {record.reason !== "" && <MetadataListItem label={t("leaverPeek.recorded")}>
                  <Text>{record.reason}</Text>
                </MetadataListItem>}
                {record.samples.length > 0 && <MetadataListItem label={t("leaverPeek.auditSample")}>
                  <InlineFacts items={record.samples.map((sample) => (
                    readOnly
                      ? <bdi key={sample.engagementId}>{sample.engagementTitle}</bdi>
                      : <Link key={sample.engagementId} href={engagementHref({ engagementId: sample.engagementId })} color="inherit"><bdi>{sample.engagementTitle}</bdi></Link>
                  ))} />
                </MetadataListItem>}
              </Facts>
            </ContentStack>
            <PeekBlock title={hasChecklist ? t("leaverPeek.offboardingItems") : t("leaverPeek.systems")} count={items.length}
              actions={offered > 0 || (!readOnly && vendors.isError)
                ? <Button variant="secondary" label={t("leaverVendors.add")} onClick={() => setAddsVendors(true)} />
                : undefined}>
              {items.length === 0 ? (
                <Text color="secondary">
                  {checklistConfigured
                    ? t("leaverPeek.noApplicableItems")
                    : t("leaverPeek.noApplicableSystems")}
                </Text>
              ) : (
                <ContentStack>
                  {sharedReason && (
                    <Text type="supporting" color="secondary">
                      {t("leaverPeek.unverifiedSystems", { count: unverified.length, value: inlineCount(unverified.length) })}
                    </Text>
                  )}
                  <RowGroups>
                  {[...groups].map(([group, members]) => (
                  <RowGroup key={group} label={<OffboardingStatus entry={members[0]!} />}>
                  <Rows aria-label={stateWord(members[0]!)}>
                  {members.map((item) => {
                    const removed = item.state === "on_time" || item.state === "late";
                    const canConfirm = !removed && !item.confirmation && item.kind !== "service_account";
                    const actions = readOnly ? [] : item.confirmation
                      ? [{ label: t("leaverPeek.withdrawConfirmation"), onClick: () => { setError(""); setOpened({ kind: "withdraw", item }); } }]
                      : canConfirm
                        ? [{
                          label: confirmLabel(item),
                          onClick: () => {
                            setError("");
                            setRemovedOn(todayUtc());
                            setReference("");
                            proofFile.reset();
                            setOpened({ kind: "confirm", item });
                          },
                        }, ...(item.vendorId === null ? [] : [{
                          label: t("leaverVendors.takeOff"),
                          isDisabled: takeOff.isPending,
                          onClick: () => takeOff.mutate({ leaverId: record.id, vendorId: item.vendorId! }),
                        }])]
                        : item.kind === "service_account" && !removed && canOpenTokens
                          ? [{ label: t("leaverPeek.handOverOrRevoke"), href: workspaceHref("api-tokens", { q: item.name }) }]
                          : [];
                    // Only a service account's kind stands by its name: the others' names already say what they are.
                    const scope = item.kind === "service_account" ? KIND_LABEL.service_account : item.targetName;
                    return (
                      <ListRow
                        key={item.key}
                        title={<ItemTitle item={item} scope={scope} hasMark={hasConnected} />}
                        meta={sharedReason && unverified.includes(item) ? undefined : <InlineFacts items={item.kind === "checklist"
                          ? [t("leaverPeek.ownedBy", { person: personFact(item.owner) }), <Fragment key="due">{t("leaverPeek.due")} <DateText value={item.deadlineOn} /></Fragment>,
                            item.ownerEligible ? null : t("leaverPeek.ownerNoLongerEligible"), item.evidenceRequired ? t("leaverPeek.evidenceRequired") : t("leaverPeek.evidenceOptional"), ...proof(item, !readOnly)]
                          : item.kind === "service_account"
                            ? proof(item, !readOnly)
                            : [kindLabel(item), ...proof(item, !readOnly)]} />}
                        date={item.kind === "service_account" && item.removedOn ? <DateText value={item.removedOn} /> : undefined}
                        menu={actions.length > 0
                          ? <MoreMenu alignment="end" label={t("leaverPeek.actions", { name: itemName(item) })} items={actions} />
                          : undefined}
                        keepsMenuSlot={!readOnly}
                      />
                    );
                  })}
                  </Rows>
                  </RowGroup>
                  ))}
                  </RowGroups>
                </ContentStack>
              )}
              {offered > 0 && !isSettled && (
                <Text type="supporting" color="secondary">
                  {t("leaverVendors.offered", { count: offered, value: inlineCount(offered) })}
                </Text>
              )}
            </PeekBlock>
            {record.vendorChanges.length > 0 && (
              <PeekBlock title={t("leaverVendors.history")}>
                <Timeline aria-label={t("leaverVendors.history")}>
                  {record.vendorChanges.map(({ name, added, by, at }) => (
                    <TimelineEntry
                      key={`${at} ${name}`}
                      icon={added ? "oc:add" : "oc:withdrawn"}
                      title={<bdi>{t(added ? "leaverVendors.added" : "leaverVendors.takenOffTitle", { name })}</bdi>}
                      by={[<bdi key="by">{personFact(by)}</bdi>]}
                      at={<DateText value={at} withTime />}
                    />
                  ))}
                </Timeline>
              </PeekBlock>
            )}
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "confirm" ? opened.item : null}>
        {(item) => (
          <FormDrawer
            title={item.kind === "checklist" ? t("leaverPeek.confirmCompletion") : item.kind === "shared_account" ? t("leaverPeek.confirmCredentialsRotated") : t("leaverPeek.confirmAccessRemoved")}
            subtitle={t("leaverPeek.confirmTitle", { person: record?.person.displayName ?? "", item: itemName(item) })}
            onClose={close}
            onSubmit={() => confirm.mutate({ item, signal: new AbortController().signal })}
            submitLabel={confirmLabel(item)}
            isSubmitting={confirm.isPending}
            isDirty={Boolean(reference.trim() || file)}
            onMissing={showMissing}
            error={error || undefined}
          >
            <DateField
              label={item.kind === "checklist" ? t("leaverPeek.completedOn") : item.kind === "shared_account" ? t("leaverPeek.rotatedOn") : t("leaverPeek.removedOn")}
              value={removedOn}
              onChange={setRemovedOn}
              isDisabled={confirm.isPending}
              status={missingStatus("day") ?? (item.kind !== "checklist" && record && removedOn && removedOn < record.leftOn
                ? { type: "warning", message: t("leaverPeek.beforeLastDay", { date: formatDate(record.leftOn) }) }
                : undefined)}
            />
            <TextInput status={missingStatus("reference")}
              label={item.kind === "checklist" && !item.evidenceRequired ? t("leaverPeek.referenceOptional") : t("leaverPeek.reference")}
              labelTooltip={t("leaverPeek.referenceHint")}
              placeholder={t("leaverPeek.forExampleIT1042")}
              value={reference}
              onChange={setReference}
              isDisabled={confirm.isPending}
            />
            {limits && (
              <FileInput
                label={t("leaverPeek.proof")}
                isOptional
                labelTooltip={t("leaverPeek.proofHint", { size: formatBytes(limits.maxBytes) })}
                value={file}
                onChange={(next) => proofFile.setFile(Array.isArray(next) ? next[0] ?? null : next)}
                accept={acceptedFiles(limits)}
                status={missingStatus("file") ?? (fileProblem ? { type: "error", message: fileProblem } : undefined)}
                isDisabled={confirm.isPending}
              />
            )}
          </FormDrawer>
        )}
      </OverlayPresence>

      <OverlayPresence value={confirmsSeveral ? record ?? null : null}>
        {(leaver) => (
          <ConfirmRemovalsDrawer access={access} record={leaver} items={removable} itemName={itemName}
            onClose={() => setConfirmsSeveral(false)}
            onFailure={(failure) => failureText(failure, t("leaverPeek.couldNotConfirmTheRemovalTryAgain"), () => setConfirmsSeveral(false))} />
        )}
      </OverlayPresence>

      <OverlayPresence value={addsVendors ? record ?? null : null}>
        {(leaver) => (
          <AddVendorsDrawer access={access} record={leaver} onClose={() => setAddsVendors(false)}
            onFailure={(failure, fallback) => failureText(failure, fallback, () => setAddsVendors(false))} />
        )}
      </OverlayPresence>

      <OverlayPresence value={undoing ? record ?? null : null}>
        {({ person, appMembership, closedRole }) => (
          <UndoDepartureDialog access={access} person={person} membership={appMembership} closedRole={closedRole}
            onClose={() => setUndoing(false)} onUndone={onClose} onScopeError={onScopeError} />
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.item : null}>
        {(item) => (
          <ConfirmDialog
            title={t("leaverPeek.withdrawQuestion")}
            description={t(item.kind === "checklist" ? "leaverPeek.withdrawItem" : "leaverPeek.withdrawRemoval", { name: itemName(item) })}
            actionLabel={t("leaverPeek.withdrawConfirmation")}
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
