import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DocumentPinDrawer } from "../controls/DocumentPinDrawer";
import { ControlApiError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { newRequestId } from "../framework-packs/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { EvidenceItemFormDrawer, NotApplicableDrawer } from "./EvidenceItemForm";
import { ItemHistoryDrawer } from "./ItemHistoryDrawer";
import { LibraryItemsDrawer } from "./LibraryItemsDrawer";
import {
  addEvidenceItem, applyLibraryChanges, definitionOf, readLibraryChanges, ITEM_CADENCE_LABELS, ITEM_NEED_LABELS, ITEM_TYPE_LABELS, linkEvidenceItemDocument,
  listEvidenceItems, reviseEvidenceItem, type EvidenceItem, type EvidenceItemDefinition, type EvidenceItemLibraryChange, type ItemDocumentChoice,
} from "./transport";
import { INTERVAL_LABELS } from "../controls/evidenceType";

/** Query keys of evidence items, scoped to the signed-in session. */
export const evidenceItemKeys = {
  control: (access: WorkspaceAccess, controlId: string) =>
    ["evidence-items", ...sessionScopeKey(access), "control", controlId] as const,
  libraryChanges: (access: WorkspaceAccess, controlId: string) =>
    ["evidence-items", ...sessionScopeKey(access), "library-changes", controlId] as const,
};

const failureMessages: Record<string, string> = {
  revision_changed: "The item changed since you opened it. Close this and try again.",
  evidence_item_retired: "The item was retired.",
  not_found: "That document version is no longer available.",
  library_changed: "The starter library changed. Close this and review the items again.",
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

function cadenceText(item: EvidenceItem) {
  if (item.cadence === "periodic" && item.interval) return INTERVAL_LABELS[item.interval];
  if (item.cadence === "periodic") return "Interval not set";
  return ITEM_CADENCE_LABELS[item.cadence];
}

function ItemRow({ item, onTask }: { item: EvidenceItem; onTask: (task: Task) => void }) {
  const applicable = item.status === "active";
  return (
    <li>
      <HStack gap={2} justify="between" vAlign="start">
        <VStack gap={1}>
          <Text as="span" weight="semibold" dir="auto">{item.name}</Text>
          <EvidenceItemStateText state={item.state} required={item.need === "required"}
            evidenceOn={item.latestDocument?.evidenceOn ?? null} dueOn={item.dueOn} />
          <Text type="supporting" dir="auto">{item.description}</Text>
          <Text type="supporting">
            {ITEM_TYPE_LABELS[item.type]} · {cadenceText(item)} · {item.providingRole} · {ITEM_NEED_LABELS[item.need]}
          </Text>
          {item.requiredWhen && <Text type="supporting" dir="auto">Required when {item.requiredWhen}</Text>}
          {item.latestDocument && (
            <Text type="supporting" dir="auto">
              {item.latestDocument.title}, version {item.latestDocument.version}
              {item.documentCount > 1 ? ` and ${item.documentCount - 1} earlier` : ""}
            </Text>
          )}
          {item.status === "not_applicable" && (
            <VStack gap={1}>
              <Text type="supporting" dir="auto">Reason: {item.notApplicableReason}</Text>
              <HStack gap={1.5} vAlign="center" wrap="wrap">
                <Text type="supporting">Marked by</Text>
                <Person person={item.revisedBy} />
                <Text type="supporting">on <DateText value={item.revisedAt} /></Text>
              </HStack>
            </VStack>
          )}
        </VStack>
        <MoreMenu label={`More actions for ${item.name}`} items={[
          { label: "Link document", onClick: () => onTask({ kind: "link", item }) },
          { label: "Edit", onClick: () => onTask({ kind: "edit", item }) },
          { label: "View history", onClick: () => onTask({ kind: "history", item }) },
          applicable
            ? { label: "Mark not applicable", onClick: () => onTask({ kind: "not_applicable", item }) }
            : { label: "Mark applicable", onClick: () => onTask({ kind: "applicable", item }) },
          { label: "Retire", variant: "destructive", onClick: () => onTask({ kind: "retire", item }) },
        ]} />
      </HStack>
    </li>
  );
}

/**
 * The evidence a control asks for, item by item, with each item's state. Adoption brings the
 * starter entry's items; operators add, edit, mark not applicable, retire, and link documents.
 */
export default function ControlEvidenceItems({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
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
    queryFn: ({ signal }) => readLibraryChanges(access, controlId, signal),
  });
  const [task, setTask] = useState<Task>();
  const [requestId, setRequestId] = useState(newRequestId);
  const [error, setError] = useState("");

  const mutation = useMutation({
    mutationFn: (run: (requestId: string) => Promise<EvidenceItem | null>) => run(requestId),
    onSuccess: (item, _run) => {
      setRequestId(newRequestId());
      if (item) list.remember(item);
      else void queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });

  function open(next: Task) {
    setError("");
    const fresh = newRequestId();
    setRequestId(fresh);
    toast.clearFailures();
    if (next.kind === "applicable") {
      const item = next.item;
      void run(() => reviseEvidenceItem(access, controlId, item,
        { ...definitionOf(item), status: "active", notApplicableReason: null }, fresh), "Marked applicable", false);
      return;
    }
    setTask(next);
  }

  // `inline` failures show in the open drawer; the rest, started from a menu or dialog, in a toast.
  async function run(work: (requestId: string) => Promise<EvidenceItem | null>, done: string, inline = true) {
    setError("");
    try {
      await mutation.mutateAsync(work);
      setTask(undefined);
      toast.done(done);
    } catch (failure) {
      if (onAccessError(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      const message = (code && failureMessages[code]) ?? "The change could not be saved. Try again.";
      if (inline) setError(message);
      else toast.failed(message);
    }
  }

  const busy = mutation.isPending;
  const save = (definition: EvidenceItemDefinition) => {
    if (task?.kind === "edit") {
      const item = task.item;
      void run((id) => reviseEvidenceItem(access, controlId, item,
        { ...definition, status: item.status, notApplicableReason: item.notApplicableReason }, id), "Evidence item saved");
    } else {
      void run((id) => addEvidenceItem(access, controlId, definition, id), "Evidence item added");
    }
  };

  return (
    <VStack as="section" aria-labelledby="control-evidence-items-heading" gap={2}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading level={3} id="control-evidence-items-heading">Evidence items</Heading>
        <Button label="Add item" variant="secondary" onClick={() => open({ kind: "add" })} />
      </HStack>
      {offered.data && offered.data.changes.length > 0 && (
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Text color="secondary">{offerText(offered.data.changes)}</Text>
          <Button label="Review items" variant="secondary" onClick={() => open({ kind: "library" })} />
        </HStack>
      )}
      {list.status === "loading" && !list.page && <Skeleton height={96} />}
      {list.status === "error" && (
        <Banner status="error" role="alert" title="Could not load evidence items."
          endContent={<Button label="Retry" variant="secondary" onClick={() => list.load()} />} />
      )}
      {list.page && items.length === 0 && (
        <Text as="p" color="secondary">This control names no evidence items yet. Add the evidence an auditor should see.</Text>
      )}
      {items.length > 0 && (
        <Panel as="ul" layout="rows" aria-label="Evidence items">
          {items.map((item) => <ItemRow key={item.id} item={item} onTask={open} />)}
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
            void run(async (id) => {
              const next = await applyLibraryChanges(access, controlId, version, libraryItemIds, id);
              queryClient.setQueryData(changesKey, next);
              return null;
            }, libraryItemIds.length === 1 ? "Evidence item added" : "Evidence items added");
          }}
          onClose={() => setTask(undefined)}
        />
      )}
      {task?.kind === "not_applicable" && (
        <NotApplicableDrawer
          isOpen={task?.kind === "not_applicable"}
          item={task?.kind === "not_applicable" ? task.item : undefined}
          busy={busy}
          error={error}
          onSave={(reason) => {
            if (task?.kind !== "not_applicable") return;
            const item = task.item;
            void run((id) => reviseEvidenceItem(access, controlId, item,
              { ...definitionOf(item), status: "not_applicable", notApplicableReason: reason }, id), "Marked not applicable");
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
            void run((id) => linkEvidenceItemDocument(access, controlId, item.id, choice, id), "Document linked");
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
          description="The item leaves this control. Its history and linked documents stay."
          actionLabel="Retire" isActionLoading={busy}
          onAction={() => {
            const item = task.item;
            void run(async (id) => {
              await reviseEvidenceItem(access, controlId, item,
                { ...definitionOf(item), status: "retired", notApplicableReason: null }, id);
              return null;
            }, "Evidence item retired", false);
          }} />
      )}
    </VStack>
  );
}
