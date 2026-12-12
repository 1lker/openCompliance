import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { DocumentPinDrawer } from "../controls/DocumentPinDrawer";
import { useControlSectionLevel, useControlSubsectionLevel } from "../controls/outline";
import type { EvidenceInterval } from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { listControlPolicies, type PolicyControlLink } from "../policies/linksTransport";
import { policyRecordHref } from "../policies/policyRoute";
import PolicyStatus from "../policies/PolicyStatus";
import { policyLinkKeys, useLinkQuery } from "../policies/queries";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  InlineFacts,
  InlineRow,
  ListRow,
  PageFailure,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { StatusMark } from "../ui/status/StatusMark";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { EvidenceItemFormDrawer, NotApplicableDialog } from "./EvidenceItemForm";
import { ItemCheckLinkDrawer } from "./ItemCheckLinkDrawer";
import { ItemHistoryDrawer } from "./ItemHistoryDrawer";
import { LibraryItemsDrawer } from "./LibraryItemsDrawer";
import { evidenceItemKeys } from "./queryKeys";
import {
  addEvidenceItem, applyLibraryChanges, cadenceText, definitionOf, readLibraryChanges, ITEM_NEED_LABELS, ITEM_TYPE_LABELS,
  linkEvidenceItemCheck, linkEvidenceItemDocument, listEvidenceItems, reviseEvidenceItem,
  type EvidenceItem, type EvidenceItemDefinition, type EvidenceItemLibraryChange, type ItemCheckChoice, type ItemDocumentChoice,
} from "./transport";

const failureMessages: Record<string, string> = {
  revision_changed: "The item changed since you opened it. Close this and try again.",
  evidence_item_retired: "The item was retired.",
  evidence_revision_changed: "The check changed since you selected it. Choose the check again.",
  evidence_tombstoned: "That check was removed under retention and can no longer be linked.",
  evidence_check_not_applicable: "A not applicable check cannot cover an evidence item.",
  library_changed: "The starter library changed. Close this and review the items again.",
  request_id_reused: "This change conflicts with one already saved. Close this and review the item before trying again.",
};

const DOCUMENT_UNAVAILABLE = "That document version is no longer available.";
const CHECK_UNAVAILABLE = "That check is no longer available.";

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
};

type Task =
  | { kind: "add" | "library" }
  | { kind: "edit" | "not_applicable" | "applicable" | "link" | "link_check" | "retire" | "history"; item: EvidenceItem };

function newestEvidenceOn(item: EvidenceItem): string | null {
  const docDate = item.latestDocument?.evidenceOn ?? null;
  const checkDate = item.latestCheck ? item.latestCheck.checkedAt.slice(0, 10) : null;
  if (docDate && checkDate) return docDate >= checkDate ? docDate : checkDate;
  return docDate ?? checkDate;
}

function offerText(changes: EvidenceItemLibraryChange[]) {
  const count = changes.length;
  const noun = count === 1 ? "evidence item" : "evidence items";
  return changes.every((change) => change.change === "added")
    ? `The starter library lists ${count} ${noun} for this control that it does not hold yet.`
    : `The starter library has ${count} new or updated ${noun} for this control.`;
}

function ItemHealthState({ item }: { item: EvidenceItem }) {
  if (item.status === "active" && item.latestCheck) {
    const checkDate = item.latestCheck.checkedAt.slice(0, 10);
    const docDate = item.latestDocument?.evidenceOn ?? null;
    const checkIsLatest = !docDate || checkDate >= docDate;
    const failedCount = item.failedCheckCount ?? 0;
    const insufficientCount = item.insufficientCheckCount ?? 0;
    if (failedCount > 0 || (checkIsLatest && item.latestCheck.result === "failed")) {
      const failedAt = item.latestFailedCheckAt
        ?? (item.latestCheck.result === "failed" ? item.latestCheck.checkedAt : null);
      const detail = failedCount > 1
        ? `${failedCount} checks`
        : failedAt
          ? <DateText value={failedAt} />
          : undefined;
      return <StatusMark form="failure" label="Check failed" detail={detail} />;
    }
    if (insufficientCount > 0 || (checkIsLatest && item.latestCheck.result === "insufficient_evidence")) {
      const insufficientAt = item.latestCheck.result === "insufficient_evidence"
        ? item.latestCheck.checkedAt
        : null;
      const detail = insufficientCount > 1
        ? `${insufficientCount} checks`
        : insufficientAt
          ? <DateText value={insufficientAt} />
          : undefined;
      return <StatusMark form="attention" label="Check insufficient" detail={detail} />;
    }
  }
  return (
    <EvidenceItemStateText
      state={item.state}
      required={item.need === "required"}
      evidenceOn={newestEvidenceOn(item)}
      dueOn={item.dueOn}
    />
  );
}

const POLICY_ITEM_PATTERN = /\bpolic(?:y|ies)\b/i;

function isNamedPolicyDocumentItem(item: EvidenceItem): boolean {
  return item.status === "active"
    && item.type === "document"
    && POLICY_ITEM_PATTERN.test(`${item.name} ${item.libraryItemId ?? ""}`);
}

function ItemRow({ item, controlInterval, busy, canChange, linkedPolicies, canOpenPolicies, onTask }: {
  item: EvidenceItem;
  controlInterval?: EvidenceInterval | null;
  busy: boolean;
  canChange: boolean;
  linkedPolicies: readonly PolicyControlLink[];
  canOpenPolicies: boolean;
  onTask: (task: Task) => void;
}) {
  const applicable = item.status === "active";
  const captionId = `evidence-item-${item.id}`;
  const isAutomated = item.type === "automated";
  const hasProof = Boolean(item.latestCheck || item.latestDocument || linkedPolicies.length > 0);
  const metaParts = [
    ITEM_TYPE_LABELS[item.type],
    cadenceText(item, controlInterval),
    item.providingRole,
    ...(item.need === "required" ? [ITEM_NEED_LABELS.required] : []),
  ];
  const metaText = metaParts.join(", ");

  const hasBody = item.status === "not_applicable"
    || (!hasProof && Boolean(item.description || item.requiredWhen))
    || Boolean(item.latestCheck)
    || Boolean(item.latestDocument)
    || linkedPolicies.length > 0;

  const primaryTask: Task = canChange && applicable
    ? { kind: isAutomated ? "link_check" : "link", item }
    : { kind: "history", item };
  const primaryHint = canChange && applicable
    ? (isAutomated ? "Link check" : "Link document")
    : "View history";

  const menuItems = canChange ? [
    ...(applicable
      ? (isAutomated
        ? [
          { label: "Link check", onClick: () => onTask({ kind: "link_check", item }) },
          { label: "Link document", onClick: () => onTask({ kind: "link", item }) },
        ]
        : [
          { label: "Link document", onClick: () => onTask({ kind: "link", item }) },
          { label: "Link check", onClick: () => onTask({ kind: "link_check", item }) },
        ])
      : []),
    { label: "Edit", onClick: () => onTask({ kind: "edit", item }) },
    { label: "View history", onClick: () => onTask({ kind: "history", item }) },
    applicable
      ? { label: "Mark not applicable", onClick: () => onTask({ kind: "not_applicable", item }) }
      : { label: "Mark applicable", onClick: () => onTask({ kind: "applicable", item }) },
    { label: "Retire", variant: "destructive" as const, onClick: () => onTask({ kind: "retire", item }) },
  ] : [];

  return (
    <ListRow
      title={<Text id={captionId} as="span" dir="auto">{item.name}</Text>}
      status={<ItemHealthState item={item} />}
      meta={<InlineFacts items={metaParts} />}
      metaTitle={metaText}
      onActivate={busy ? undefined : () => onTask(primaryTask)}
      activateHint={primaryHint}
      menu={menuItems.length > 0 ? (
        <MoreMenu
          label={`More actions for ${item.name}`}
          isDisabled={busy}
          items={menuItems}
        />
      ) : undefined}
      body={hasBody ? (
        <TightStack>
          {item.status === "not_applicable" ? (
            <InlineRow>
              <Text type="supporting" dir="auto">Reason: {item.notApplicableReason}</Text>
              <Person person={item.revisedBy} inline />
              <Text type="supporting" color="secondary">
                <DateText value={item.revisedAt} />
              </Text>
            </InlineRow>
          ) : !hasProof ? (
            <InlineFacts
              items={[
                item.description ? <Text as="span" type="inherit" color="inherit" dir="auto">{item.description}</Text> : false,
                item.requiredWhen ? <Text as="span" type="inherit" color="inherit" dir="auto">Required when {item.requiredWhen}</Text> : false,
              ]}
            />
          ) : null}
          {item.latestCheck && (
            <InlineRow>
              <Text type="supporting" dir="auto">{item.latestCheck.checkTitle}</Text>
              <CheckResultBadge result={item.latestCheck.result} size="supporting" />
              <InlineFacts
                items={[
                  <>Checked <DateText value={item.latestCheck.checkedAt} withTime /></>,
                  item.latestCheck.selfReported && SELF_REPORTED,
                  (item.failedCheckCount ?? 0) > 0 && item.latestCheck.result !== "failed"
                    && `${item.failedCheckCount} failed`,
                  item.checkCount > 1 && `${item.checkCount - 1} earlier`,
                ]}
              />
            </InlineRow>
          )}
          {item.latestDocument && (
            <InlineFacts
              items={[
                <Text as="span" type="inherit" color="inherit" dir="auto">{item.latestDocument.title}, version {item.latestDocument.version}</Text>,
                item.latestDocument.uploadedThrough && (
                  <>Uploaded<ThroughApiToken name={item.latestDocument.uploadedThrough} /></>
                ),
                item.documentCount > 1 && `${item.documentCount - 1} earlier`,
              ]}
            />
          )}
          {linkedPolicies.length > 0 && (
            <TightStack>
              {linkedPolicies.map((link) => (
                <InlineRow key={link.id}>
                  {canOpenPolicies ? (
                    <Link href={policyRecordHref(link.policy.policyId)} color="inherit">
                      {link.policy.title}
                    </Link>
                  ) : (
                    <Text type="supporting" dir="auto">{link.policy.title}</Text>
                  )}
                  <PolicyStatus
                    state={link.policy.inForceRevision !== null && link.policy.state !== "in_force" ? "in_force" : link.policy.state}
                    revision={link.policy.inForceRevision ?? undefined}
                    size="supporting"
                  />
                </InlineRow>
              ))}
            </TightStack>
          )}
        </TightStack>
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
  hideAddMenu = false,
  openAddItemSignal = 0,
  extraAddActions,
  onAccessError,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  controlId: string;
  controlInterval?: EvidenceInterval | null;
  canChange: boolean;
  hideAddMenu?: boolean;
  openAddItemSignal?: number;
  extraAddActions?: readonly { label: string; onClick: () => void }[];
  onAccessError: (failure: unknown) => boolean;
  onEvidenceChange?: (source: "document" | "check") => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = evidenceItemKeys.control(access, controlId);
  const list = usePagedRecordsQuery<EvidenceItem>(
    key,
    (after, signal) => listEvidenceItems(access, controlId, after, signal),
    (failure) => { if (!isAuthError(failure)) onAccessError(failure); },
  );
  const items = useMemo(
    () => [...(list.page?.items ?? [])].sort((left, right) => Number(BigInt(left.id) - BigInt(right.id))),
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
  const canOpenPolicies = !lacksViewCapability(access, "policies");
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
      if (evidenceSource) {
        invalidateControlData(queryClient, access);
        onEvidenceChange?.(evidenceSource);
      }
    },
  });

  function open(next: Task) {
    setError("");
    toast.clearFailures();
    if (next.kind === "applicable") {
      const item = next.item;
      void run({
        payload: { kind: "applicable", item: item.id, revision: item.revision },
        send: (requestId) => reviseEvidenceItem(access, controlId, item,
          { ...definitionOf(item), status: "active", notApplicableReason: null }, requestId),
        done: "Marked applicable",
        revises: item.id,
      });
      return;
    }
    setTask(next);
  }

  /** The request ID of what is sent: the one it had before when the payload is the same, a new one otherwise. */
  function requestIdFor(payload: unknown) {
    flushSync(() => setPayloadKey(JSON.stringify(payload)));
    return requestIds.current("item");
  }

  // A failure shows in the drawer or dialog the change was started from; one started from a menu, in a toast.
  async function run({ payload, send, done, missing, revises, changesOffer, evidenceSource }: Submission) {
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
        setError(missing);
        list.load();
        return;
      }
      if (isAuthError(failure) || onAccessError(failure)) return;
      const code = apiErrorCode(failure);
      const message = (code && failureMessages[code]) ?? "The change could not be saved. Try again.";
      if (started) setError(message);
      else toast.failed(message);
    }
  }

  const busy = mutation.isPending;
  const save = (definition: EvidenceItemDefinition) => {
    const item = task?.kind === "edit" ? task.item : undefined;
    void run({
      payload: { kind: task?.kind, item: item?.id, revision: item?.revision, definition },
      send: (requestId) => item
        ? reviseEvidenceItem(access, controlId, item,
          { ...definition, status: item.status, notApplicableReason: item.notApplicableReason }, requestId)
        : addEvidenceItem(access, controlId, definition, requestId),
      done: item ? "Evidence item saved" : "Evidence item added",
      revises: item?.id,
    });
  };

  const hasLibraryOffer = Boolean(offered.data && offered.data.changes.length > 0);
  const regionActions = canChange && (hasLibraryOffer || !hideAddMenu) ? (
    <>
      {hasLibraryOffer && (
        <Button label="Review items" variant="secondary" isDisabled={busy} onClick={() => open({ kind: "library" })} />
      )}
      {!hideAddMenu && (
        extraAddActions && extraAddActions.length > 0 ? (
          <DropdownMenu
            button={{ label: "Add evidence", variant: "secondary", isDisabled: busy }}
            alignment="end"
          >
            <DropdownMenuItem label="Add item" onClick={() => open({ kind: "add" })} />
            {extraAddActions.map((action) => (
              <DropdownMenuItem key={action.label} label={action.label} onClick={action.onClick} />
            ))}
          </DropdownMenu>
        ) : (
          <Button label="Add item" variant="secondary" isDisabled={busy} onClick={() => open({ kind: "add" })} />
        )
      )}
    </>
  ) : undefined;

  return (
    <Region title="Evidence items" level={sectionLevel} headingId="control-evidence-items-heading"
      description={canChange && hasLibraryOffer && offered.data ? offerText(offered.data.changes) : undefined}
      actions={regionActions}>
      {list.status === "loading" && !list.page && (
        <RegionSkeleton label="Loading evidence items" rows={3} />
      )}
      {list.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load evidence items."
          onRetry={() => list.load()}
        />
      )}
      {list.page && items.length === 0 && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No evidence items yet"
          description={canChange
            ? "Add an item or attach a document, check, or manual record."
            : "No evidence items are listed for this control."}
        />
      )}
      {items.length > 0 && (
        <Rows aria-label="Evidence items">
          {items.map((item) => (
            <ItemRow
              key={item.id}
              item={item}
              controlInterval={controlInterval}
              busy={busy}
              canChange={canChange}
              linkedPolicies={item.id === primaryPolicyItemId ? inForcePolicies : []}
              canOpenPolicies={canOpenPolicies}
              onTask={open}
            />
          ))}
        </Rows>
      )}
      {list.page?.nextBefore && (
        <Actions>
          <Button label="Load more items" variant="secondary" isDisabled={busy}
            onClick={() => list.load(list.page?.nextBefore ?? null)} />
        </Actions>
      )}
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
            const noun = libraryItemIds.length === 1 ? "Evidence item" : "Evidence items";
            void run({
              payload: { kind: "library", version, libraryItemIds: [...libraryItemIds].sort() },
              send: async (requestId) => {
                const next = await applyLibraryChanges(access, controlId, version, libraryItemIds, requestId);
                queryClient.setQueryData(changesKey, next);
                return null;
              },
              done: `${noun} ${added ? "added" : updated ? "updated" : "applied"}`,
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
                done: "Marked not applicable",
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
            label="Link document"
            subtitle={`The control keeps this exact version as evidence for ${activeItem.name}.`}
            submitLabel="Link document"
            uploadSubmitLabel="Upload and link"
            onPin={(choice: ItemDocumentChoice) => {
              void run({
                payload: { kind: "link", item: activeItem.id, choice },
                send: (requestId) => linkEvidenceItemDocument(access, controlId, activeItem.id, choice, requestId),
                done: "Document linked",
                missing: DOCUMENT_UNAVAILABLE,
                evidenceSource: "document",
              });
            }}
            onClose={() => setTask(undefined)}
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
                done: "Check linked",
                missing: CHECK_UNAVAILABLE,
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
      <OverlayPresence value={task?.kind === "retire" ? task.item : null}>
        {(activeItem) => (
          <ConfirmDialog
            isOpen
            onClose={() => setTask(undefined)}
            title={`Retire ${activeItem.name}?`}
            description="The item leaves this control. Its history and linked documents stay."
            error={error || undefined}
            actionLabel={error ? "Retry retirement" : "Retire"}
            isBusy={busy}
            onConfirm={() => {
              void run({
                payload: { kind: "retire", item: activeItem.id, revision: activeItem.revision },
                send: async (requestId) => {
                  await reviseEvidenceItem(access, controlId, activeItem,
                    { ...definitionOf(activeItem), status: "retired", notApplicableReason: null }, requestId);
                  return null;
                },
                done: "Evidence item retired",
                revises: activeItem.id,
                changesOffer: activeItem.libraryItemId !== null,
              });
            }}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
