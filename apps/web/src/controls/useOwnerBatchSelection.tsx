import type { SelectAllState } from "../ui/layout/useBulkSelection";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { type TablePlugin } from "@astryxdesign/core/Table";
import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { BULK_SELECTION_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { SelectionToolbarFrame, useBulkSelection } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerBatchDialog, type OwnerBatchRegister } from "./BulkReassignOwnerDialog";
import { skippedNoticeDescription, skippedNoticeTitle, type BatchChange, type SkippedOwnerItem, type SkippedOwnerNotice } from "./ownerBatch";
import type { OwnerBatchOutcome } from "./ownerBatchTransport";

type Reason = SkippedOwnerItem["reason"];

/** A change besides Reassign owner that a register offers for its selected rows. */
export type SecondBatchAction = {
  /** The toolbar button. */
  label: string;
  /** The words of the notice for skipped rows. */
  change: BatchChange;
  doneMessage: (count: number) => string;
  renderDialog: (dialog: {
    selectedIds: readonly string[];
    onClose: () => void;
    onSuccess: (outcome: OwnerBatchOutcome<Reason>) => void;
    onUnconfirmed: () => void;
  }) => ReactNode;
};

export type OwnerBatchSelection<T extends Record<string, unknown>> = {
  /** The table's `plugins`, or `undefined` when the member cannot change owners in a batch or the screen is narrow. */
  selectAll?: SelectAllState;
  plugins: { selection: TablePlugin<T> } | undefined;
  /** The selection toolbar with Reassign owner while rows are selected, for `SelectionToolbarSlot`. */
  selectionToolbar: ReactNode;
  /** The notice naming the selected records the batch left as they were, for the page's `notice`. */
  notice: ReactNode;
  /** The owner dialog, for the page's `overlays`. */
  dialog: ReactNode;
};

/**
 * Row selection with one bulk action, Reassign owner, for a register whose owner batch answers record IDs
 * (Vendors, Incidents, Assets): the selection toolbar, the owner dialog, the done toast and the notice for skipped rows.
 */
export function useOwnerBatchSelection<T extends Record<string, unknown>>({
  access,
  rows,
  getLabel,
  canReassign,
  register,
  toolbarLabel,
  scopeKey,
  tableRef,
  onAccessChange,
  onReassigned,
  secondAction,
}: {
  access: WorkspaceAccess;
  rows: readonly T[];
  getLabel: (row: T) => string;
  canReassign: boolean;
  register: OwnerBatchRegister<OwnerBatchOutcome<Reason>>;
  /** The selection toolbar's accessible name, for example `Bulk vendor actions`. */
  toolbarLabel: string;
  /** What the selection, the dialog and the notice belong to: they end when it changes (workspace, member, list). */
  scopeKey: string;
  tableRef: RefObject<HTMLTableElement | null>;
  onAccessChange: (error?: ApiError) => void;
  /** After a batch: the IDs that changed, to refresh the list and mark a single changed row. */
  onReassigned: (updatedIds: readonly string[]) => void;
  /** Another change the same selection can get, beside Reassign owner. */
  secondAction?: SecondBatchAction;
}): OwnerBatchSelection<T> {
  const { t } = useTranslation("controls-frameworks");
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const enabled = canReassign && !narrow;
  const selection = useBulkSelection({
    rows,
    idKey: "id",
    getLabel,
    limit: register.limit ?? BULK_SELECTION_MAX,
    scopeKey: JSON.stringify([access.workspaceId, access.memberId, access.role, canReassign]),
  });
  const [targets, setTargets] = useState<{ id: string; title: string }[] | null>(null);
  const targetIds = useMemo(() => targets?.map((target) => target.id) ?? null, [targets]);
  const [isSecond, setIsSecond] = useState(false);
  const [skippedNotice, setSkippedNotice] = useState<SkippedOwnerNotice & { change?: BatchChange } | null>(null);
  const bannerRef = useRef<HTMLDivElement>(null);
  const [shownScope, setShownScope] = useState(scopeKey);
  if (shownScope !== scopeKey) {
    setShownScope(scopeKey);
    setTargets(null);
    setSkippedNotice(null);
  }
  useEffect(() => {
    if (skippedNotice) bannerRef.current?.scrollIntoView({ block: "nearest" });
  }, [skippedNotice]);
  const plugins = useMemo(
    () => (enabled ? { selection: selection.plugin } : undefined),
    [enabled, selection.plugin],
  );

  function open(second: boolean) {
    setIsSecond(second);
    const chosen = selection.items.map(({ id, label }) => ({ id, title: label }));
    if (chosen.length > 0) setTargets(chosen);
  }

  function finish(outcome: OwnerBatchOutcome<Reason>) {
    const titleById = new Map<string, string>();
    for (const row of rows) titleById.set(String(row.id), getLabel(row));
    for (const target of targets ?? []) titleById.set(target.id, target.title);
    const { one, many } = register.noun;
    selection.clear();
    setTargets(null);
    setSkippedNotice(outcome.skipped.length > 0
      ? {
        updatedCount: outcome.updated.length,
        skipped: outcome.skipped.map((item) => ({
          id: item.id,
          title: titleById.get(item.id) ?? t("a1", { value: one }),
          reason: item.reason,
        })),
        change: isSecond ? secondAction?.change : undefined,
      }
      : null);
    const count = outcome.updated.length;
    if (count > 0 && isSecond && secondAction) toast.done(secondAction.doneMessage(count));
    else if (count > 0) toast.done(t("recordsReassigned", { count, value: count === 1 ? one : formatCount(count), second: many }));
    onReassigned(outcome.updated.map((item) => item.id));
    tableRef.current?.focus({ preventScroll: true });
  }

  const selectionToolbar = enabled && selection.state.hasSelection ? (
    <SelectionToolbarFrame
      aria-label={toolbarLabel}
      selection={selection.state}
      label={t("selected1", { value: register.noun.many })}
      clearLabel={t("unselectAll")}
      renderSelectionLabel={(count) => selection.countLabel(count)}
      startContent={(
        <>
          <Button label={t("reassignOwner")} variant="secondary" onClick={() => open(false)} />
          {secondAction && <Button label={secondAction.label} variant="secondary" onClick={() => open(true)} />}
        </>
      )}
    />
  ) : undefined;

  const notice = skippedNotice ? (
    <Banner
      ref={bannerRef}
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice, register.noun, skippedNotice.change)}
      description={skippedNoticeDescription(skippedNotice.skipped, register.noun, skippedNotice.change)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const dialog = (
    <OverlayPresence value={canReassign ? targetIds : null}>
      {(ids) => isSecond && secondAction ? secondAction.renderDialog({
        selectedIds: ids,
        onClose: () => setTargets(null),
        onSuccess: finish,
        onUnconfirmed: () => onReassigned([]),
      }) : (
        <OwnerBatchDialog
          isOpen
          access={access}
          selectedIds={ids}
          register={register}
          onClose={() => setTargets(null)}
          onSuccess={finish}
          onUnconfirmed={() => onReassigned([])}
          onAccessChange={onAccessChange}
          returnFocusFallbackRef={tableRef}
        />
      )}
    </OverlayPresence>
  );

  return { plugins, selectAll: enabled ? selection.selectAll : undefined, selectionToolbar, notice, dialog };
}
