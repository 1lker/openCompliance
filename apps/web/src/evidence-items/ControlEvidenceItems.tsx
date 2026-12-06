import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { ApiError, type WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { DocumentPinDrawer } from "../controls/DocumentPinDrawer";
import { ControlApiError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { Person } from "../ui/Person";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { EvidenceItemFormDrawer, NotApplicableDialog } from "./EvidenceItemForm";
import { ItemHistoryDrawer } from "./ItemHistoryDrawer";
import { LibraryItemsDrawer } from "./LibraryItemsDrawer";
import { evidenceItemKeys } from "./queryKeys";
import {
  addEvidenceItem, applyLibraryChanges, cadenceText, definitionOf, readLibraryChanges, ITEM_NEED_LABELS, ITEM_TYPE_LABELS, linkEvidenceItemDocument,
  listEvidenceItems, reviseEvidenceItem, type EvidenceItem, type EvidenceItemDefinition, type EvidenceItemLibraryChange, type ItemDocumentChoice,
} from "./transport";
import { useControlSectionLevel } from "../controls/outline";

const failureMessages: Record<string, string> = {
  revision_changed: "The item changed since you opened it. Close this and try again.",
  evidence_item_retired: "The item was retired.",
  library_changed: "The starter library changed. Close this and review the items again.",
  request_id_reused: "This change conflicts with one already saved. Close this and review the item before trying again.",
};

const DOCUMENT_UNAVAILABLE = "That document version is no longer available.";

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
};

type Task =
  | { kind: "add" | "library" }
  | { kind: "edit" | "not_applicable" | "applicable" | "link" | "retire" | "history"; item: EvidenceItem };

function offerText(changes: EvidenceItemLibraryChange[]) {
  const count = changes.length;
  const noun = count === 1 ? "evidence item" : "evidence items";
  return changes.every((change) => change.change === "added")
    ? `The starter library lists ${count} ${noun} for this control that it does not hold yet.`
    : `The starter library has ${count} new or updated ${noun} for this control.`;
}

function ItemRow({ item, busy, canChange, onTask }: {
  item: EvidenceItem; busy: boolean; canChange: boolean; onTask: (task: Task) => void;
}) {
  const applicable = item.status === "active";
  return (
    <li>
      <HStack gap={2} justify="between" vAlign="start">
        <VStack gap={1}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Text as="span" weight="semibold" dir="auto">{item.name}</Text>
            <EvidenceItemStateText state={item.state} required={item.need === "required"}
              evidenceOn={item.latestDocument?.evidenceOn ?? null} dueOn={item.dueOn} />
          </HStack>
          <Text type="supporting">
            {ITEM_TYPE_LABELS[item.type]} · {cadenceText(item)} · {item.providingRole} · {ITEM_NEED_LABELS[item.need]}
          </Text>
          <VStack gap={1}>
            <Text dir="auto">{item.description}</Text>
            {item.requiredWhen && <Text dir="auto">Required when {item.requiredWhen}</Text>}
            {item.status === "not_applicable" && <Text dir="auto">Reason: {item.notApplicableReason}</Text>}
          </VStack>
          {item.status === "not_applicable" && (
            <HStack gap={0.5} vAlign="center" wrap="wrap" paddingInlineStart={2}>
              <HStack paddingInlineEnd={2}><Person person={item.revisedBy} /></HStack>
              <Text type="supporting">Marked not applicable <DateText value={item.revisedAt} /></Text>
            </HStack>
          )}
          {item.latestDocument && (
            <HStack paddingInlineStart={2}>
              <Text type="supporting" dir="auto">
                {item.latestDocument.title}, version {item.latestDocument.version}
                {item.latestDocument.uploadedThrough && (
                  <> · Uploaded<ThroughApiToken name={item.latestDocument.uploadedThrough} /></>
                )}
                {item.documentCount > 1 ? ` · ${item.documentCount - 1} earlier` : ""}
              </Text>
            </HStack>
          )}
        </VStack>
        <MoreMenu label={`More actions for ${item.name}`} isDisabled={busy} items={canChange ? [
          { label: "Link document", onClick: () => onTask({ kind: "link", item }) },
          { label: "Edit", onClick: () => onTask({ kind: "edit", item }) },
          { label: "View history", onClick: () => onTask({ kind: "history", item }) },
          applicable
            ? { label: "Mark not applicable", onClick: () => onTask({ kind: "not_applicable", item }) }
            : { label: "Mark applicable", onClick: () => onTask({ kind: "applicable", item }) },
          { label: "Retire", variant: "destructive", onClick: () => onTask({ kind: "retire", item }) },
        ] : [
          { label: "View history", onClick: () => onTask({ kind: "history", item }) },
        ]} />
      </HStack>
    </li>
  );
}

/**
 * The evidence a control asks for, item by item, with each item's state. Adoption brings the
 * starter entry's items; the members who change the control add, edit, mark not applicable,
 * retire, and link documents. Every member who reads the control reads its items and their history.
 */
export default function ControlEvidenceItems({ access, controlId, canChange, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  canChange: boolean;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = evidenceItemKeys.control(access, controlId);
  const list = usePagedRecordsQuery<EvidenceItem>(
    key,
    (after, signal) => listEvidenceItems(access, controlId, after, signal),
    (failure) => { onAccessError(failure); },
  );
  const items = useMemo(
    () => [...(list.page?.items ?? [])].sort((left, right) => Number(BigInt(left.id) - BigInt(right.id))),
    [list.page],
  );
  const changesKey = evidenceItemKeys.libraryChanges(access, controlId);
  const offered = useQuery({
    queryKey: changesKey,
    queryFn: ({ signal }) => readLibraryChanges(access, controlId, bounded(signal)),
  });
  const offerFailure = offered.error;
  const { rejectScope } = list;
  useEffect(() => { if (offerFailure) rejectScope(offerFailure); }, [offerFailure, rejectScope]);
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [payloadKey, setPayloadKey] = useState("");
  const { getRequestId, rotateRequestId } = useStableRequestId(payloadKey);
  const requestIds = useRef(getRequestId);
  requestIds.current = getRequestId;

  const mutation = useMutation({
    mutationFn: ({ send, requestId }: { send: Submission["send"]; requestId: string } & Pick<Submission, "revises" | "changesOffer">) => send(requestId),
    onSuccess: (item, { revises, changesOffer }) => {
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
  async function run({ payload, send, done, missing, revises, changesOffer }: Submission) {
    setError("");
    const started = task;
    const requestId = requestIdFor(payload);
    try {
      await mutation.mutateAsync({ send, requestId, revises, changesOffer });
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
      if (onAccessError(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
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

  return (
    <Region title="Evidence items" level={sectionLevel} headingId="control-evidence-items-heading"
      description={canChange && offered.data && offered.data.changes.length > 0 ? offerText(offered.data.changes) : undefined}
      actions={canChange ? (
        <>
          {offered.data && offered.data.changes.length > 0 && (
            <Button label="Review items" variant="secondary" isDisabled={busy} onClick={() => open({ kind: "library" })} />
          )}
          <Button label="Add item" variant="secondary" isDisabled={busy} onClick={() => open({ kind: "add" })} />
        </>
      ) : undefined}>
      {list.status === "loading" && !list.page && (
        <Panel layout="rows" aria-busy>
          {[0, 1, 2].map((row) => (
            <VStack key={row} gap={1.5}>
              <Skeleton height="var(--spacing-5)" width="55%" />
              <Skeleton height="var(--spacing-4)" width="35%" />
              <Skeleton height="var(--spacing-5)" width="85%" />
            </VStack>
          ))}
        </Panel>
      )}
      {list.status === "error" && (
        <Banner status="error" role="alert" title="Could not load evidence items."
          endContent={<Button label="Retry" variant="secondary" onClick={() => list.load()} />} />
      )}
      {list.page && items.length === 0 && (
        <Text as="p" color="secondary">
          This control names no evidence items yet.{canChange && " Add the evidence an auditor should see."}
        </Text>
      )}
      {items.length > 0 && (
        <Panel as="ul" layout="rows" aria-label="Evidence items">
          {items.map((item) => <ItemRow key={item.id} item={item} busy={busy} canChange={canChange} onTask={open} />)}
        </Panel>
      )}
      {list.page?.nextBefore && (
        <Button label="Load more items" variant="secondary" isDisabled={busy}
          onClick={() => list.load(list.page?.nextBefore ?? null)} />
      )}
      {(task?.kind === "add" || task?.kind === "edit") && (
        <EvidenceItemFormDrawer
          isOpen={task?.kind === "add" || task?.kind === "edit"}
          item={task?.kind === "edit" ? task.item : undefined}
          busy={busy}
          error={error}
          onSave={save}
          onClose={() => setTask(undefined)}
        />
      )}
      {task?.kind === "library" && (
        <LibraryItemsDrawer
          isOpen={task?.kind === "library"}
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
      )}
      {task?.kind === "not_applicable" && (
        <NotApplicableDialog
          isOpen={task?.kind === "not_applicable"}
          item={task?.kind === "not_applicable" ? task.item : undefined}
          busy={busy}
          error={error}
          onSave={(reason) => {
            if (task?.kind !== "not_applicable") return;
            const item = task.item;
            void run({
              payload: { kind: "not_applicable", item: item.id, revision: item.revision, reason },
              send: (requestId) => reviseEvidenceItem(access, controlId, item,
                { ...definitionOf(item), status: "not_applicable", notApplicableReason: reason }, requestId),
              done: "Marked not applicable",
              revises: item.id,
            });
          }}
          onClose={() => setTask(undefined)}
        />
      )}
      {task?.kind === "link" && (
        <DocumentPinDrawer
          isOpen={task?.kind === "link"}
          busy={busy}
          error={error}
          label="Link document"
          subtitle={task?.kind === "link" ? `The control keeps this exact version as evidence for ${task.item.name}.` : undefined}
          submitLabel="Link version"
          onPin={(choice: ItemDocumentChoice) => {
            if (task?.kind !== "link") return;
            const item = task.item;
            void run({
              payload: { kind: "link", item: item.id, choice },
              send: (requestId) => linkEvidenceItemDocument(access, controlId, item.id, choice, requestId),
              done: "Document linked",
              missing: DOCUMENT_UNAVAILABLE,
            });
          }}
          onClose={() => setTask(undefined)}
        />
      )}
      {task?.kind === "history" && (
        <ItemHistoryDrawer access={access} controlId={controlId} item={task?.kind === "history" ? task.item : undefined}
          onClose={() => setTask(undefined)} onAccessError={onAccessError} />
      )}
      {task?.kind === "retire" && (
        <AlertDialog isOpen
          onOpenChange={(open) => { if (!open && !busy) setTask(undefined); }}
          title={`Retire ${task.item.name}?`}
          description={[error, "The item leaves this control. Its history and linked documents stay."].filter(Boolean).join(" ")}
          actionLabel={error ? "Retry retirement" : "Retire"} isActionLoading={busy}
          onAction={() => {
            const item = task.item;
            void run({
              payload: { kind: "retire", item: item.id, revision: item.revision },
              send: async (requestId) => {
                await reviseEvidenceItem(access, controlId, item,
                  { ...definitionOf(item), status: "retired", notApplicableReason: null }, requestId);
                return null;
              },
              done: "Evidence item retired",
              revises: item.id,
              changesOffer: item.libraryItemId !== null,
            });
          }} />
      )}
    </Region>
  );
}
