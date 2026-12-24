import { DecisionGroup } from "../ui/layout/DecisionRows";
import type { GroupTone } from "../ui/layout/GroupMark";
import { ProofRow } from "../ui/layout/ProofRows";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { testTitle } from "../i18n/testTitles";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { DocumentPinDrawer } from "../controls/DocumentPinDrawer";
import { listAllDocumentPins, type DocumentPin } from "../controls/documentPinsTransport";
import { UnlinkEvidenceDialog, unlinkItem, type LinkedEvidence } from "../controls/UnlinkEvidenceDialog";
import { useConfirmDocument } from "../controls/useConfirmDocument";
import type { ControlTest } from "../controls/controlTestsTransport";
import { checkReading, controlTestRow, type ControlProof } from "../controls/useControlProof";
import type { EvidenceInterval } from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { iso27001Href } from "../iso27001-isms/route";
import { listControlPolicies, type PolicyControlLink } from "../policies/linksTransport";
import { policyRecordHref } from "../policies/policyRoute";
import { policyLinkKeys, useLinkQuery } from "../policies/queries";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, PageFailure, RecordPages } from "../ui/layout";
import { RegisterReference } from "../ui/layout/RegisterCells";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { EvidenceItemFormDrawer, NotApplicableDialog } from "./EvidenceItemForm";
import { ItemCheckLinkDrawer } from "./ItemCheckLinkDrawer";
import { ItemRecordLinkDrawer } from "./ItemRecordLinkDrawer";
import { ItemHistoryDrawer } from "./ItemHistoryDrawer";
import { LibraryItemsDrawer } from "./LibraryItemsDrawer";
import { evidenceItemKeys } from "./queryKeys";
import { needsRequiredEvidence, useWaitingItem } from "./useWaitingItem";
import {
  addEvidenceItem, applyLibraryChanges, cadenceText, definitionOf, readLibraryChanges, ITEM_NEED_LABELS, ITEM_TYPE_LABELS,
  linkEvidenceItemCheck, linkEvidenceItemDocument, linkEvidenceItemRecord, listEvidenceItems, reviseEvidenceItem, unlinkEvidenceItemRecord,
  type EvidenceItem, type EvidenceItemDefinition, type EvidenceItemLibraryChange, type ItemCheckChoice, type ItemDocumentChoice, type LinkedRecord,
} from "./transport";

const failureMessages: Record<string, string> = {
  get revision_changed() { return translate("theItemChangedSinceYouOpenedItClose"); },
  get evidence_item_retired() { return translate("theItemWasRetired"); },
  get evidence_revision_changed() { return translate("theCheckChangedSinceYouSelectedItChoose"); },
  get evidence_tombstoned() { return translate("thatCheckWasRemovedUnderRetentionAndCan"); },
  get evidence_check_not_applicable() { return translate("aNotApplicableCheckCannotCoverAnEvidence"); },
  get link_already_ended() { return translate("theItemChangedSinceYouOpenedItClose"); },
  get library_changed() { return translate("theStarterLibraryChangedCloseThisAndReview"); },
  get request_id_reused() { return translate("thisChangeConflictsWithOneAlreadySavedClose"); },
};

/**
 * Why a link was refused, as one sentence. A file the drawer uploaded stays there, so the message never sends the
 * member away from it: Retry links the same file, as Pin document does.
 */
/** How many rows of what stands show before the rest is one press away. */
const PROOF_PREVIEW = 6;

/** Astryx caps a menu at 300 px, which hid the last action of an item's menu on a phone. In px; the viewport still bounds it. */
const ITEM_MENU_MAX_HEIGHT = 520;

function linkFailureMessage(failure: unknown, afterUpload: boolean): string {
  const code = apiErrorCode(failure);
  const refusal = code === "evidence_item_retired"
    ? translate("theItemWasRetiredText")
    : code === "evidence_tombstoned"
      ? translate("thatDocumentVersionWasDeletedUnderRetentionAndText")
      : code === "evidence_date_after_upload"
        ? translate("theEvidenceDateCanTBeLaterThan")
        : code === "request_id_reused"
          ? translate("thisLinkConflictsWithOneAlreadySavedTry")
          : failure instanceof ApiError && failure.status === 404
            ? translate("thatDocumentVersionIsNoLongerAvailable")
            : translate("theDocumentCouldNotBeLinkedTryAgain");
  return afterUpload
    ? translate("theDocumentWasUploadedBut1", { value: refusal })
    : `${refusal.charAt(0).toUpperCase()}${refusal.slice(1)}`;
}

/** One change to send: what it is, so a retry keeps its request ID, and how the screen takes the answer. */
type Submission = {
  /** The same payload is the same request, and keeps its request ID. */
  payload: unknown;
  send: (requestId: string) => Promise<EvidenceItem | null>;
  done: string;
  /** Said in the open drawer when the answer is not found: the one thing the change names that can be gone. */
  missing?: string;
  /** The item whose history the change adds to, or every item of the control. */
  revises?: string | "all";
  /** Set when the change decides what the starter library offers the control, as retiring an item the library shipped does. */
  changesOffer?: boolean;
  /** Set when the change attaches evidence that updates the control's freshness and sibling sections. */
  evidenceSource?: "document" | "check";
  /** Set for a document link, true when the drawer uploaded the file it links: a failure then says the file was kept. */
  linksUpload?: boolean;
};

type Task =
  | { kind: "add" | "library" }
  | { kind: "unlink_record"; item: EvidenceItem; record: LinkedRecord }
  | { kind: "use_policy"; item: EvidenceItem; policy: PolicyControlLink["policy"] }
  | { kind: "unlink"; item: EvidenceItem; evidence: LinkedEvidence }
  | { kind: "edit" | "link_record" | "not_applicable" | "applicable" | "confirm" | "link" | "link_check" | "retire" | "history"; item: EvidenceItem };

type DatedResult = { checkedAt: string; result: NonNullable<EvidenceItem["testResult"]>["result"] };

/** The newer of two checks by run time; either may be absent. */
function newerCheck(left: DatedResult | null | undefined, right: DatedResult | null | undefined): DatedResult | null {
  if (!left) return right ?? null;
  if (!right) return left;
  return right.checkedAt > left.checkedAt ? right : left;
}

/** The check behind an item's state: the newer of its newest linked check and today's connector test result. */
function shownCheck(item: EvidenceItem) {
  return newerCheck(item.latestCheck, item.testResult);
}

/** The newest day a linked document or approved record is evidence for. */
function newestFileOn(item: EvidenceItem): string | null {
  const days = [item.latestDocument?.evidenceOn, ...item.records.map((record) => record.inForce?.evidenceOn)];
  return days.filter((day) => day !== undefined).sort().at(-1) ?? null;
}

function newestEvidenceOn(item: EvidenceItem): string | null {
  const docDate = newestFileOn(item);
  // An insufficient connector test result is never evidence for the item, so it gives no date.
  const test = item.testResult?.result === "insufficient_evidence" ? null : item.testResult;
  const check = newerCheck(item.latestCheck, test);
  const checkDate = check ? check.checkedAt.slice(0, 10) : null;
  if (docDate && checkDate) return docDate >= checkDate ? docDate : checkDate;
  return docDate ?? checkDate;
}

function offerText(changes: EvidenceItemLibraryChange[]) {
  const count = changes.length;
  return changes.every((change) => change.change === "added")
    ? translate("missingLibraryItems", { count, value: formatCount(count) })
    : translate("updatedLibraryItems", { count, value: formatCount(count) });
}

/** What an item's row says: where it belongs on the page, its mark, and its state in words with the day it rests on. */
function itemReading(item: EvidenceItem): {
  group: "needs" | "suggested" | "proof" | "idle"; tone: GroupTone; state: string; date?: string | null; checks?: number; isTimed?: boolean;
} {
  if (item.status === "not_applicable") return { group: "idle", tone: "idle", state: translate("notApplicableText") };
  const check = shownCheck(item);
  if (item.status === "active" && check) {
    const fileOn = newestFileOn(item);
    const checkIsLatest = !fileOn || check.checkedAt.slice(0, 10) >= fileOn;
    const failed = item.failedCheckCount ?? 0;
    const insufficient = item.insufficientCheckCount ?? 0;
    if (failed > 0 || (checkIsLatest && check.result === "failed")) {
      return {
        group: "needs", tone: "danger", state: translate("checkFailed"), checks: failed,
        date: item.latestFailedCheckAt ?? (check.result === "failed" ? check.checkedAt : null),
      };
    }
    if (insufficient > 0 || (checkIsLatest && check.result === "insufficient_evidence")) {
      return {
        group: "needs", tone: "gap", state: translate("insufficientEvidence"), checks: insufficient,
        date: check.result === "insufficient_evidence" ? check.checkedAt : null,
      };
    }
  }
  switch (item.state) {
    // Only what the control requires is work to do; the rest is offered.
    case "missing": return item.need === "required"
      ? { group: "needs", tone: "attention", state: translate("missing") }
      : { group: "suggested", tone: "idle", state: translate("missing") };
    case "stale": return { group: "needs", tone: "attention", state: translate("stale"), date: newestEvidenceOn(item) };
    case "due_soon": return { group: "proof", tone: "attention", isTimed: true, state: translate("dueSoon"), date: item.dueOn };
    case "current": return { group: "proof", tone: "good", state: translate("current"), date: newestEvidenceOn(item) };
    default: return { group: "needs", tone: "idle", state: translate("notAvailable") };
  }
}

/** Whether an item's row already says a test's result: the item names the test's rule and shows the same outcome. */
function saysResultOf(item: EvidenceItem, test: ControlTest): boolean {
  return item.status === "active" && item.rule?.split("@")[0] === test.ruleId
    && itemReading(item).tone === checkReading(test.result).tone;
}

/** The form that adds evidence to an item: a check for an automated item, a document for the others. */
function addEvidenceTask(item: EvidenceItem): Task {
  return { kind: item.type === "automated" ? "link_check" : "link", item };
}

const POLICY_ITEM_PATTERN = /\bpolic(?:y|ies)\b/i;

function isNamedPolicyDocumentItem(item: EvidenceItem): boolean {
  return item.status === "active"
    && item.type === "document"
    && POLICY_ITEM_PATTERN.test(`${item.name} ${item.libraryItemId ?? ""}`);
}

function sameName(left: string, right: string): boolean {
  return left.trim().localeCompare(right.trim(), undefined, { sensitivity: "accent" }) === 0;
}

/**
 * What already stands behind an item, as facts for its meta line: why it is not applicable, or how many checks
 * cover it, its newest document, and the policy in force. The receipts themselves live under "Linked checks",
 * "Pinned documents" and the item's history.
 */
function proofFacts(
  item: EvidenceItem, linkedPolicies: readonly PolicyControlLink[], failedChecks: number,
  recordHref: (record: LinkedRecord) => string | undefined,
) {
  if (item.status === "not_applicable") {
    return [
      item.notApplicableReason
        ? <Text as="span" type="inherit" color="inherit" dir="auto">{translate("reasonText")} {item.notApplicableReason}</Text>
        : false,
      <Person person={item.revisedBy} inline />,
      <DateText value={item.revisedAt} />,
    ];
  }
  // Today's connector test result is named when no check is linked; a count says the rest.
  const resultTitle = !item.latestCheck && item.testResult ? item.testResult.checkTitle : null;
  return [
    failedChecks > 0 && item.checkCount > 1
      ? translate("failedChecks", { value: formatCount(failedChecks), second: formatCount(item.checkCount) })
      : item.checkCount > (resultTitle ? 1 : 0) && translate("checkCount", { count: item.checkCount, value: formatCount(item.checkCount) }),
    resultTitle && <Text as="span" type="inherit" color="inherit" dir="auto">{testTitle(resultTitle)}</Text>,
    // A document named like its item is said once: the row's title names it, the meta line gives its version.
    item.latestDocument && (
      sameName(item.latestDocument.title, item.name)
        ? translate("versionNumber", { value: item.latestDocument.version })
        : (
          <Text as="span" type="inherit" color="inherit" dir="auto">
            {item.latestDocument.title}{translate("versionText")} {item.latestDocument.version}
          </Text>
        )
    ),
    item.latestDocument?.changedControlRevision !== undefined && translate("controlChangedReviewDocument"),
    item.latestDocument?.uploadedThrough && <>{translate("uploaded")}<ThroughApiToken name={item.latestDocument.uploadedThrough} /></>,
    // An approved record is said like a document, and opens where its approved version stands.
    ...item.records.map((record) => {
      const href = recordHref(record);
      const linked = (words: string) => (href ? <RegisterReference href={href}>{words}</RegisterReference> : words);
      const version = record.inForce
        ? `${translate("versionNumber", { value: record.inForce.version })} ${translate("inForce")}` : translate("noApprovedVersion");
      return (
        <Text key={record.linkId} as="span" type="inherit" color="inherit" dir="auto">
          {sameName(record.title, item.name) ? linked(version) : <>{linked(record.title)} · {version}</>}
        </Text>
      );
    }),
    linkedPolicies.length === 1 && (
      <Text as="span" type="inherit" color="inherit" dir="auto">{linkedPolicies[0]!.policy.title} {translate("inForce")}</Text>
    ),
    linkedPolicies.length > 1 && translate("recordPoliciesInForce", { value: formatCount(linkedPolicies.length) }),
  ];
}

function documentOf({ pinId, title, documentId, version }: NonNullable<EvidenceItem["latestDocument"]>): LinkedEvidence {
  return { kind: "document", id: pinId, title, documentId, version };
}

function checkOf({ linkId, checkTitle }: NonNullable<EvidenceItem["latestCheck"]>): LinkedEvidence {
  return { kind: "check", id: linkId, title: testTitle(checkTitle) };
}

/** The control's attached documents an item does not rest on yet, each version and date once. */
function unlinkedPins(item: EvidenceItem, pins: readonly DocumentPin[] | undefined) {
  const same = (left: Pick<DocumentPin, "documentId" | "version" | "evidenceOn">, right: typeof left) =>
    left.documentId === right.documentId && left.version === right.version && left.evidenceOn === right.evidenceOn;
  return pins?.filter((pin, index) => pins.findIndex((other) => same(other, pin)) === index
    && !(item.latestDocument && same(item.latestDocument, pin)));
}

function ItemRow({ item, controlInterval, busy, canChange, isRetired, isSettled, linkedPolicies: controlPolicies, recordHref, onTask }: {
  item: EvidenceItem;
  controlInterval?: EvidenceInterval | null;
  busy: boolean;
  canChange: boolean;
  /** The control is retired: nothing can be added, so the row shows no state that asks for action. */
  isRetired: boolean;
  /** The control is retired or excluded: its rows ask for nothing. */
  isSettled: boolean;
  linkedPolicies: readonly PolicyControlLink[];
  /** Where a linked record opens, for a member who can open it. */
  recordHref: (record: LinkedRecord) => string | undefined;
  onTask: (task: Task) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const applicable = item.status === "active";
  const reading = itemReading(item);
  // A policy the item already rests on is said once, as its evidence.
  const linkedPolicies = controlPolicies.filter((link) => !item.records.some((record) => record.policyId === link.policy.policyId));
  const isAutomated = item.type === "automated";
  const baseFacts = [
    ITEM_TYPE_LABELS[item.type],
    ...(applicable ? [
      cadenceText(item, controlInterval),
      item.providingRole,
      item.need === "required" && ITEM_NEED_LABELS.required,
    ] : []),
  ];
  const metaParts = [
    ...baseFacts,
    reading.tone !== "danger" && (reading.checks ?? 0) > 1 && t("recordChecks", { value: formatCount(reading.checks!) }),
    ...proofFacts(item, linkedPolicies, reading.tone === "danger" ? reading.checks ?? 0 : 0, recordHref),
  ];

  const primaryTask: Task = canChange && applicable
    ? addEvidenceTask(item)
    : { kind: "history", item };
  const primaryHint = canChange && applicable
    ? (isAutomated ? t("linkCheck") : t("linkDocument"))
    : t("viewHistory");

  // One policy in force behind an item that asks for a policy: a press confirms it. With several, the member chooses.
  const usePolicyTask: Task | undefined = linkedPolicies.length === 0 || !isNamedPolicyDocumentItem(item) ? undefined
    : linkedPolicies.length === 1 ? { kind: "use_policy", item, policy: linkedPolicies[0]!.policy } : { kind: "link_record", item };

  const menuItems: NonNullable<MoreMenuProps["items"]> = canChange ? [
    ...(applicable
      ? (isAutomated
        ? [
          { label: t("linkCheck"), onClick: () => onTask({ kind: "link_check", item }) },
          { label: t("linkDocument"), onClick: () => onTask({ kind: "link", item }) },
        ]
        : [
          { label: t("linkDocument"), onClick: () => onTask({ kind: "link", item }) },
          { label: t("linkApprovedPolicy"), onClick: () => onTask({ kind: "link_record", item }) },
          { label: t("linkCheck"), onClick: () => onTask({ kind: "link_check", item }) },
        ])
      : []),
    ...(applicable && item.latestDocument?.changedControlRevision ? [{ label: t("confirmStillValid"), onClick: () => onTask({ kind: "confirm", item }) }] : []),
    { label: t("edit"), onClick: () => onTask({ kind: "edit", item }) },
    { label: t("viewHistory"), onClick: () => onTask({ kind: "history", item }) },
    applicable
      ? { label: t("markNotApplicable"), onClick: () => onTask({ kind: "not_applicable", item }) }
      : { label: t("markApplicable"), onClick: () => onTask({ kind: "applicable", item }) },
    { type: "divider" as const },
    ...(item.latestDocument ? [unlinkItem(t("unlinkDocument"), () => onTask({ kind: "unlink", item, evidence: documentOf(item.latestDocument!) }))] : []),
    ...item.records.map((record) => unlinkItem(t("unlink1", { value: record.title }), () => onTask({ kind: "unlink_record", item, record }))),
    // Of several checks the row names none, so each is unlinked under Linked checks.
    ...(item.latestCheck && item.linkedCheckIds?.length === 1 ? [unlinkItem(t("unlinkCheck"), () => onTask({ kind: "unlink", item, evidence: checkOf(item.latestCheck!) }))] : []),
    { label: t("retire"), variant: "destructive" as const, onClick: () => onTask({ kind: "retire", item }) },
  ] : [];

  return (
    <ProofRow
      tone={isSettled ? "idle" : reading.tone}
      isTimed={!isSettled && reading.isTimed}
      title={item.name}
      detail={<InlineFacts items={metaParts} />}
      state={isRetired ? undefined : reading.state}
      date={isRetired ? undefined : reading.date}
      onOpen={busy ? undefined : () => onTask(primaryTask)}
      openHint={primaryHint}
      action={canChange && applicable && !isSettled && item.state === "missing" && (reading.group === "needs" || reading.group === "suggested")
        ? usePolicyTask
          ? { label: t("usePolicy"), isDisabled: busy, onClick: () => onTask(usePolicyTask) }
          : { label: t("add"), isDisabled: busy, onClick: () => onTask(primaryTask) }
        : undefined}
      menu={menuItems.length > 0 ? (
        <DropdownMenu
          button={{
            label: t("moreActionsFor1", { value: item.name }),
            tooltip: t("moreActionsFor1", { value: item.name }),
            icon: <Icon icon="moreHorizontal" />,
            variant: "ghost",
            isIconOnly: true,
            isDisabled: busy,
          }}
          hasChevron={false}
          items={menuItems}
          menuMaxHeight={ITEM_MENU_MAX_HEIGHT}
        />
      ) : undefined}
    />
  );
}

/**
 * The evidence a control asks for, item by item, with each item's state. Adoption brings the
 * starter entry's items; the members who change the control add, edit, mark not applicable,
 * retire, and link documents or checks. Every member who reads the control reads its items and their history.
 */
export default function ControlEvidenceItems({
  access,
  controlId,
  controlInterval,
  canChange,
  isRetired = false,
  isOutOfScope = false,
  others,
  hideAddMenu = false,
  openAddItemSignal = 0,
  openAddMissingSignal = 0,
  extraAddActions,
  onAccessError,
  onEvidenceChange,
  onItemsChange,
}: {
  access: WorkspaceAccess;
  controlId: string;
  controlInterval?: EvidenceInterval | null;
  canChange: boolean;
  isRetired?: boolean;
  /** The control is excluded, so nothing on it waits for work: its records stand in one group. */
  isOutOfScope?: boolean;
  /** What the control's tests, checks and review add to the items' own rows. */
  others: ControlProof;
  hideAddMenu?: boolean;
  openAddItemSignal?: number;
  /** Opens the form of the first item that waits for evidence, or the form for a new item when none does. */
  openAddMissingSignal?: number;
  extraAddActions?: readonly { label: string; onClick: () => void }[];
  onAccessError: (failure: unknown) => boolean;
  onEvidenceChange?: (source: "document" | "check") => void;
  /** Called after any other change of the items: what the control still misses can be different now. */
  onItemsChange?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = evidenceItemKeys.control(access, controlId);
  const list = usePagedRecordsQuery<EvidenceItem>(
    key,
    (after, signal) => listEvidenceItems(access, controlId, after, signal),
    (failure) => { if (!isAuthError(failure)) onAccessError(failure); },
    { numbered: true },
  );
  const items = useMemo(
    () => [...(list.page?.items ?? [])].sort((left, right) =>
      Number(needsRequiredEvidence(right)) - Number(needsRequiredEvidence(left)) || Number(BigInt(left.id) - BigInt(right.id))),
    [list.page],
  );
  const changesKey = evidenceItemKeys.libraryChanges(access, controlId);
  const offered = useQuery({
    queryKey: changesKey,
    queryFn: ({ signal }) => readLibraryChanges(access, controlId, withRequestTimeout(signal)),
  });
  const onNonAuthScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);
  const policyLinks = useLinkQuery(
    policyLinkKeys.controlPolicies(access, controlId),
    (signal) => listControlPolicies(access, controlId, signal),
    onNonAuthScopeError,
  );
  const inForcePolicies = useMemo(
    () => (policyLinks.data ?? []).filter((link) => link.current && link.policy.inForceRevision !== null),
    [policyLinks.data],
  );
  const primaryPolicyItemId = useMemo(() => {
    const named = items.filter(isNamedPolicyDocumentItem);
    const chosen = named.find((item) => item.need === "required")
      ?? named[0]
      ?? items.find((item) => item.status === "active" && item.type === "document" && item.need === "required")
      ?? items.find((item) => item.status === "active" && item.type === "document");
    return chosen?.id ?? null;
  }, [items]);
  const offerFailure = offered.error;
  const { rejectScope } = list;
  useEffect(() => { if (offerFailure) rejectScope(offerFailure); }, [offerFailure, rejectScope]);
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [payloadKey, setPayloadKey] = useState("");
  const { getRequestId, rotateRequestId } = useStableRequestId(payloadKey);
  const requestIds = useRef(getRequestId);
  requestIds.current = getRequestId;
  const handledAddItemSignal = useRef(openAddItemSignal);

  useEffect(() => {
    if (openAddItemSignal > handledAddItemSignal.current && canChange) {
      handledAddItemSignal.current = openAddItemSignal;
      setError("");
      toast.clearFailures();
      setTask({ kind: "add" });
    }
  }, [openAddItemSignal, canChange, toast]);

  const { isRead: isListRead, item: waitingItem } = useWaitingItem(access, controlId, canChange && list.status !== "unavailable");
  const handledAddMissingSignal = useRef(openAddMissingSignal);
  useEffect(() => {
    // Pressed before the items are read, the button waits here for them.
    if (openAddMissingSignal > handledAddMissingSignal.current && canChange && isListRead) {
      handledAddMissingSignal.current = openAddMissingSignal;
      setError("");
      toast.clearFailures();
      setTask(waitingItem ? addEvidenceTask(waitingItem) : { kind: "add" });
    }
  }, [openAddMissingSignal, canChange, isListRead, toast, waitingItem]);

  const mutation = useMutation({
    mutationFn: ({ send, requestId }: { send: Submission["send"]; requestId: string } & Pick<Submission, "revises" | "changesOffer" | "evidenceSource">) => send(requestId),
    onSuccess: (item, { revises, changesOffer, evidenceSource }) => {
      rotateRequestId();
      if (item) list.remember(item);
      else void queryClient.invalidateQueries({ queryKey: key, exact: true });
      if (changesOffer) void queryClient.invalidateQueries({ queryKey: changesKey, exact: true });
      // An item's history is read again the next time it is opened, not shown from before the change.
      if (revises) {
        queryClient.removeQueries({
          queryKey: evidenceItemKeys.history(access, controlId, revises === "all" ? undefined : revises),
          exact: revises !== "all",
        });
      }
      invalidateControlData(queryClient, access);
      if (evidenceSource) onEvidenceChange?.(evidenceSource);
      else onItemsChange?.();
    },
  });

  const { confirm, isConfirming } = useConfirmDocument(access, controlId, onAccessError, () => {
    void queryClient.invalidateQueries({ queryKey: key, exact: true });
    onEvidenceChange?.("document");
  });

  function open(next: Task) {
    setError("");
    toast.clearFailures();
    if (next.kind === "confirm") {
      const document = next.item.latestDocument;
      if (document?.changedControlRevision) confirm({ ...document, revision: document.changedControlRevision });
      return;
    }
    if (next.kind === "applicable") {
      const item = next.item;
      void run({
        payload: { kind: "applicable", item: item.id, revision: item.revision },
        send: (requestId) => reviseEvidenceItem(access, controlId, item,
          { ...definitionOf(item), status: "active", notApplicableReason: null }, requestId),
        done: t("markedApplicable"),
        revises: item.id,
      });
      return;
    }
    if (next.kind === "use_policy") {
      linkRecord(next.item, { kind: "policy", policyId: next.policy.policyId });
      return;
    }
    setTask(next);
  }

  function linkRecord(item: EvidenceItem, { kind, policyId }: Pick<LinkedRecord, "kind" | "policyId">) {
    void run({
      payload: { kind: "link_record", item: item.id, record: kind, policyId },
      send: (requestId) => linkEvidenceItemRecord(access, controlId, item.id, { kind, policyId }, requestId),
      done: t("evidenceLinked"),
      missing: t("thatPolicyIsNoLongerInForce"),
      evidenceSource: "document",
    });
  }

  /** The request ID of what is sent: the one it had before when the payload is the same, a new one otherwise. */
  function requestIdFor(payload: unknown) {
    flushSync(() => setPayloadKey(JSON.stringify(payload)));
    return requestIds.current("item");
  }

  // A failure shows in the drawer or dialog the change was started from; one started from a menu, in a toast.
  async function run({ payload, send, done, missing, revises, changesOffer, evidenceSource, linksUpload }: Submission) {
    setError("");
    const started = task;
    const requestId = requestIdFor(payload);
    try {
      await mutation.mutateAsync({ send, requestId, revises, changesOffer, evidenceSource });
      setTask((current) => (current === started ? undefined : current));
      toast.done(done);
    } catch (failure) {
      // A not found answer names the control or the one thing the change points at. Reading the
      // list again tells which: it withdraws the control when that is what is gone.
      if (missing && failure instanceof ApiError && failure.status === 404) {
        const message = linksUpload === undefined ? missing : linkFailureMessage(failure, linksUpload);
        if (started) setError(message);
        else toast.failed(message);
        list.load();
        return;
      }
      if (isAuthError(failure) || onAccessError(failure)) return;
      const code = apiErrorCode(failure);
      if (linksUpload !== undefined) {
        if (code === "request_id_reused") rotateRequestId();
        setError(linkFailureMessage(failure, linksUpload));
        return;
      }
      const message = (code && failureMessages[code]) ?? t("theChangeCouldNotBeSavedTryAgain");
      if (started) setError(message);
      else toast.failed(message);
    }
  }

  const linkedItemId = task?.kind === "link" ? task.item.id : undefined;
  const attached = useQuery({
    queryKey: [...evidenceItemKeys.control(access, controlId), "attached"],
    queryFn: ({ signal }) => listAllDocumentPins(access, controlId, withRequestTimeout(signal)),
    enabled: linkedItemId !== undefined,
  });

  const busy = mutation.isPending || isConfirming;
  const save = (definition: EvidenceItemDefinition) => {
    const item = task?.kind === "edit" ? task.item : undefined;
    void run({
      payload: { kind: task?.kind, item: item?.id, revision: item?.revision, definition },
      send: (requestId) => item
        ? reviseEvidenceItem(access, controlId, item,
          { ...definition, status: item.status, notApplicableReason: item.notApplicableReason }, requestId)
        : addEvidenceItem(access, controlId, definition, requestId),
      done: item ? t("evidenceItemSaved") : t("evidenceItemAdded"),
      revises: item?.id,
    });
  };

  const hasLibraryOffer = Boolean(offered.data && offered.data.changes.length > 0);
  const regionActions = canChange && (hasLibraryOffer || !hideAddMenu) ? (
    <>
      {hasLibraryOffer && (
        <Button label={t("reviewItems")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "library" })} />
      )}
      {!hideAddMenu && (
        extraAddActions && extraAddActions.length > 0 ? (
          <DropdownMenu
            button={{ label: t("addEvidence"), variant: "secondary", isDisabled: busy }}
            alignment="end"
          >
            <DropdownMenuItem label={t("addItem")} onClick={() => open({ kind: "add" })} />
            {extraAddActions.map((action) => (
              <DropdownMenuItem key={action.label} label={action.label} onClick={action.onClick} />
            ))}
          </DropdownMenu>
        ) : (
          <Button label={t("addItem")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "add" })} />
        )
      )}
    </>
  ) : undefined;

  const recordHref = (record: LinkedRecord) => {
    if (record.policyId !== null) return lacksViewCapability(access, "policies") ? undefined : policyRecordHref(record.policyId);
    return lacksViewCapability(access, "iso27001-isms") ? undefined : iso27001Href({ section: "soa" });
  };
  const isOneGroup = isRetired || isOutOfScope;
  const row = (item: EvidenceItem) => (
    <ItemRow
      key={`item:${item.id}`}
      item={item}
      controlInterval={controlInterval}
      busy={busy}
      canChange={canChange}
      isRetired={isRetired}
      isSettled={isOneGroup}
      linkedPolicies={item.id === primaryPolicyItemId ? inForcePolicies : []}
      recordHref={recordHref}
      onTask={open}
    />
  );
  const itemRows = (group: "needs" | "suggested" | "proof" | "idle") => items.filter((item) => itemReading(item).group === group).map(row);
  // One result is one row: the item that names the test speaks for it.
  const tests = isOneGroup ? others.tests : others.tests.filter((test) => !items.some((item) => saysResultOf(item, test)));
  const testRows = (isPassed: boolean) => tests.filter((test) => (test.result === "passed") === isPassed).map(controlTestRow);
  const needs = isOneGroup ? [] : [...testRows(false), ...others.needs, ...itemRows("needs")];
  const suggested = isOneGroup ? [] : itemRows("suggested");
  const proof = isOneGroup
    ? [...items.map(row), ...testRows(false), ...others.needs, ...testRows(true), ...others.proof]
    : [...itemRows("proof"), ...testRows(true), ...others.proof];
  const idle = isOneGroup ? [] : itemRows("idle");
  // One page of a longer list cannot say how many there are.
  const isPaged = !list.page || list.hasNext || list.pageNumber > 1;
  const sized = (rows: readonly unknown[]) => (isPaged ? undefined : rows.length);
  const isLoading = (list.status === "loading" && !list.page) || others.status === "loading";

  return (
    <>
      {isLoading && <RegionSkeleton label={t("loadingEvidenceItems")} rows={3} />}
      {list.status === "error" && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadEvidenceItems")}
          onRetry={() => list.load()}
        />
      )}
      {others.status === "error" && (
        <PageFailure kind="load" title={t("couldNotLoadControlTests")} onRetry={others.retry} />
      )}
      {others.isOutdated && <PageFailure kind="refresh" title={t("couldNotRefreshControl")} onRetry={others.retry} />}
      {!isLoading && needs.length > 0 && (
        <DecisionGroup title={t("needsWork")} count={sized(needs)}>{needs}</DecisionGroup>
      )}
      {!isLoading && suggested.length > 0 && (
        <DecisionGroup title={t("suggestedEvidence")} count={sized(suggested)}>{suggested}</DecisionGroup>
      )}
      {!isLoading && (list.page || proof.length > 0) && (
        <DecisionGroup title={isOneGroup ? t("evidence") : t("inPlace")} count={sized(proof)} preview={PROOF_PREVIEW} action={regionActions}
          note={(canChange && hasLibraryOffer && offered.data && offerText(offered.data.changes)) || undefined}
          empty={others.status === "error" ? t("couldNotLoadControlTests")
            // The dated evidence behind the health can be a record of its own section further down.
            : [t(others.health?.evidenceDate ? "evidenceListedBelow" : "nothingInPlace"), items.length === 0 && canChange && !isOneGroup && t("addAnItemOrAttachADocumentCheck")].filter(Boolean).join(" ")}>
          {proof}
        </DecisionGroup>
      )}
      {!isLoading && idle.length > 0 && (
        <DecisionGroup title={t("notApplicableText")} count={sized(idle)}>{idle}</DecisionGroup>
      )}
      <RecordPages label={t("evidenceItemPages")} page={list.pageNumber} hasMore={list.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={items.length}
        isDisabled={busy || list.busy} onChange={list.goTo}
        failure={list.pageFailed
          ? { title: t("couldNotLoadMoreEvidenceItems"), onRetry: list.retryPage, isRetrying: list.busy }
          : undefined} />
      <OverlayPresence value={task?.kind === "add" || task?.kind === "edit" ? task : null}>
        {(activeTask) => (
          <EvidenceItemFormDrawer
            isOpen
            item={activeTask.kind === "edit" ? activeTask.item : undefined}
            busy={busy}
            error={error}
            onSave={save}
            onClose={() => setTask(undefined)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "library"}>
        <LibraryItemsDrawer
          isOpen
          changes={offered.data?.changes ?? []}
          busy={busy}
          error={error}
          onApply={(libraryItemIds) => {
            const version = offered.data?.version;
            if (version === undefined) return;
            const taken = (offered.data?.changes ?? []).filter((change) => libraryItemIds.includes(change.libraryItemId));
            const updated = taken.every((change) => change.change === "changed");
            const added = taken.every((change) => change.change === "added");
            void run({
              payload: { kind: "library", version, libraryItemIds: [...libraryItemIds].sort() },
              send: async (requestId) => {
                const next = await applyLibraryChanges(access, controlId, version, libraryItemIds, requestId);
                queryClient.setQueryData(changesKey, next);
                return null;
              },
              done: t(added ? "addedLibraryItems" : updated ? "updatedLibraryItems" : "appliedLibraryItems", { count: libraryItemIds.length }),
              revises: taken.some((change) => change.change === "changed") ? "all" : undefined,
            });
          }}
          onClose={() => setTask(undefined)}
        />
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "not_applicable" ? task.item : null}>
        {(activeItem) => (
          <NotApplicableDialog
            isOpen
            item={activeItem}
            busy={busy}
            error={error}
            onSave={(reason) => {
              void run({
                payload: { kind: "not_applicable", item: activeItem.id, revision: activeItem.revision, reason },
                send: (requestId) => reviseEvidenceItem(access, controlId, activeItem,
                  { ...definitionOf(activeItem), status: "not_applicable", notApplicableReason: reason }, requestId),
                done: t("markedNotApplicable"),
                revises: activeItem.id,
              });
            }}
            onClose={() => setTask(undefined)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "link" ? task.item : null}>
        {(activeItem) => (
          <DocumentPinDrawer
            isOpen
            access={access}
            onAccessError={onAccessError}
            busy={busy}
            error={error}
            label={t("linkDocument")}
            subtitle={activeItem.name}
            note={t("theControlKeepsThisExactVersionAsEvidence", { value: activeItem.name })}
            submitLabel={t("linkDocument")}
            uploadSubmitLabel={t("uploadAndLink")}
            attached={unlinkedPins(activeItem, attached.data)}
            onPin={(choice: ItemDocumentChoice, source) => {
              void run({
                payload: { kind: "link", item: activeItem.id, choice },
                send: (requestId) => linkEvidenceItemDocument(access, controlId, activeItem.id, choice, requestId),
                done: t("documentLinked"),
                missing: t("thatDocumentVersionIsNoLongerAvailableText"),
                evidenceSource: "document",
                linksUpload: source.uploaded,
              });
            }}
            onClose={() => setTask(undefined)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "link_record" ? task.item : null}>
        {(activeItem) => (
          <ItemRecordLinkDrawer
            isOpen
            access={access}
            controlId={controlId}
            item={activeItem}
            busy={busy}
            error={error}
            onLink={(choice) => linkRecord(activeItem, choice)}
            onClose={() => setTask(undefined)}
            onAccessError={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "unlink_record" ? task : null}>
        {({ item: activeItem, record }) => (
          <ConfirmDialog
            isOpen
            onClose={() => setTask(undefined)}
            title={t("unlinkRecordQuestion", { value: record.title })}
            description={t("theItemNoLongerCountsItAsEvidence")}
            error={error || undefined}
            actionLabel={t("unlink")}
            isBusy={busy}
            onConfirm={() => {
              void run({
                payload: { kind: "unlink_record", item: activeItem.id, link: record.linkId },
                send: (requestId) => unlinkEvidenceItemRecord(access, controlId, activeItem.id, record.linkId, requestId),
                done: t("evidenceUnlinked"),
                evidenceSource: "document",
              });
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "link_check" ? task.item : null}>
        {(activeItem) => (
          <ItemCheckLinkDrawer
            isOpen
            access={access}
            item={activeItem}
            busy={busy}
            error={error}
            onLink={(choice: ItemCheckChoice) => {
              void run({
                payload: { kind: "link_check", item: activeItem.id, choice },
                send: (requestId) => linkEvidenceItemCheck(access, controlId, activeItem.id, choice, requestId),
                done: t("checkLinked"),
                missing: t("thatCheckIsNoLongerAvailable"),
                evidenceSource: "check",
              });
            }}
            onClearError={() => setError("")}
            onClose={() => setTask(undefined)}
            onAccessError={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "history" ? task.item : null}>
        {(activeItem) => (
          <ItemHistoryDrawer access={access} controlId={controlId} item={activeItem}
            onClose={() => setTask(undefined)} onAccessError={onAccessError} />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "unlink" ? task.evidence : null}>
        {(evidence) => (
          <UnlinkEvidenceDialog
            access={access}
            controlId={controlId}
            evidence={evidence}
            onAccessError={onAccessError}
            onClose={() => setTask(undefined)}
            onUnlinked={() => {
              setTask(undefined);
              void queryClient.invalidateQueries({ queryKey: key, exact: true });
              onEvidenceChange?.(evidence.kind);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "retire" ? task.item : null}>
        {(activeItem) => (
          <ConfirmDialog
            isOpen
            onClose={() => setTask(undefined)}
            title={t("retire1", { value: activeItem.name })}
            description={t("theItemLeavesThisControlItsHistoryAnd")}
            error={error || undefined}
            actionLabel={error ? t("retryRetirement") : t("retire")}
            isBusy={busy}
            onConfirm={() => {
              void run({
                payload: { kind: "retire", item: activeItem.id, revision: activeItem.revision },
                send: async (requestId) => {
                  await reviseEvidenceItem(access, controlId, activeItem,
                    { ...definitionOf(activeItem), status: "retired", notApplicableReason: null }, requestId);
                  return null;
                },
                done: t("evidenceItemRetired"),
                revises: activeItem.id,
                changesOffer: activeItem.libraryItemId !== null,
              });
            }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
