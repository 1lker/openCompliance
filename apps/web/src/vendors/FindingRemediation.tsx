import { useTranslation } from "react-i18next";
import { translate } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import AssignTaskDrawer, { type AssignCopy } from "../connector-remediation/AssignTaskDrawer";
import {
  assignTask, closeTask, loadDueDates, loadSourceTasks, type DueDateDefaults, type RemediationSourceKind, type RemediationTask,
} from "../connector-remediation/transport";
import { changesOwnerOnly, dueDatesFailureOf, failureOf, openTaskOf, type Assignment, type DueDatesFailure, type WriteFailure } from "../connector-remediation/useConnectorRemediation";
import { isProgramRecordId } from "../program-scope/transport";
import { riskRecordHref } from "../risk-register/route";
import { createRequestId } from "../shared/requestId";
import { Actions, ContentStack, NestedWorkItemRow, RowWithAction } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { VendorFinding } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** What the drawers of an item that closes by decision say about the record it was opened from. */
export type DecisionCopy = AssignCopy & { closeSubtitle: string };

const VENDOR_COPY: DecisionCopy = {
  get openTitle() { return translate("openItem"); },
  get subtitle() { return translate("ownerResolution"); },
  get severityDescription() { return translate("defaultDueDate"); },
  get dueDescription() { return translate("dueDateHint"); },
  get itemNoun() { return translate("item"); },
  get closeSubtitle() { return translate("closureHint"); },
};

/** What the line of a remediation item that closes by decision shows. */
export type DecisionItem = Pick<RemediationTask, "id" | "status" | "owner" | "unowned" | "severity" | "dueOn" | "overdue" | "closureNote">;

const CLOSE_FAILURE: Record<"conflict" | "failed", string> = {
  get conflict() { return translate("itemChanged"); },
  get failed() { return translate("closeFailed"); },
};

/** What the line of an item shows, so that focus can wait for the state a save produced. */
function stateOf(item: { id: string; status: string; owner: { id: string } | null; unowned: boolean } | null): string {
  return item ? `${item.id}:${item.status}:${item.status === "open" && item.unowned ? "" : item.owner?.id ?? ""}` : "none";
}

/**
 * A vendor review finding with the remediation item it opened: status, owner and due date, or
 * for an operator the action to open one. An open item can change owner; no check run can close
 * it, so an operator closes it with a note. After a save, and when a link names the item, focus
 * moves to the item's line.
 */
export function FindingRemediation({ finding, access, linked, onSaved, onOutdated, onAccessChange }: {
  finding: VendorFinding;
  access: WorkspaceAccess;
  /** The remediation item a link asked to bring into view. */
  linked: string | null;
  onSaved: (message: string) => void;
  onOutdated: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const riskHref = isProgramRecordId(finding.riskId) && !isRoleRestricted(access, "risk-register")
    ? riskRecordHref(finding.riskId)
    : undefined;
  return (
    <DecisionRemediation
      label={finding.title}
      sourceKind="vendor_finding"
      sourceId={finding.id}
      item={finding.remediation}
      copy={{ ...VENDOR_COPY, subtitle: finding.title }}
      access={access}
      linked={linked}
      onSaved={onSaved}
      onOutdated={onOutdated}
      onAccessChange={onAccessChange}
    >
      <Text>
        {finding.title}
        {finding.riskTitle && (
          <Text type="supporting" color="secondary">
            {tVendor("riskLink")}
            {riskHref ? (
              <TextLink href={riskHref} type="inherit">
                {finding.riskTitle}
              </TextLink>
            ) : (
              finding.riskTitle
            )}
          </Text>
        )}
      </Text>
    </DecisionRemediation>
  );
}

/**
 * The remediation item a record opened that closes by an operator's decision (a vendor finding or a
 * control review): status, owner and due date, or for an operator the action to open one. An open
 * item can change owner and close with a note. After a save, and when a link names the item, focus
 * moves to the item's line.
 */
export function DecisionRemediation({
  label, sourceKind, sourceId, item, copy, access, linked, onSaved, onOutdated, onAccessChange, children,
}: {
  /** The record's name, for the group's accessible name. */
  label: string;
  sourceKind: RemediationSourceKind;
  sourceId: string;
  item: DecisionItem | null;
  copy: DecisionCopy;
  access: WorkspaceAccess;
  /** The remediation item a link asked to bring into view. */
  linked: string | null;
  onSaved: (message: string) => void;
  /** A form closed after a refused save, so `item` is older than what is recorded. */
  onOutdated: () => void;
  onAccessChange: (error?: ApiError) => void;
  /** The record's own line above the item. */
  children?: ReactNode;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const [drawer, setDrawer] = useState<"assign" | "close" | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const line = useRef<HTMLDivElement>(null);
  const menu = useRef<HTMLButtonElement>(null);
  const request = useRef<{ key: string; id: string } | null>(null);
  const savingRef = useRef(false);
  const closeFocusCleanupRef = useRef<(() => void) | null>(null);
  const operator = access.role === "operator";
  // Opening, reassigning and closing an item are program management's, as their routes require.
  const manages = operator && reachesSection(access, "assignRemediation");
  const canVerify = operator && reachesSection(access, "verifyRemediation");
  const open = item?.status === "open";
  const active = item?.status === "open" || item?.status === "fixed";
  const shown = stateOf(item);
  const named = item !== null && item.id === linked;

  // The reload that follows a save replaces the controls, so focus waits for the state it produced
  // and for any closing modal FormDrawer to finish exiting so inertness never drops `.focus()`.
  // Store the cleanup in a ref rather than returning it from this effect: `setSaved(null)` re-runs
  // the effect immediately and would otherwise cancel `focusAfterClosingModals` before exit finishes.
  useEffect(() => {
    if (saved !== shown) return;
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = focusAfterClosingModals(() => line.current);
    setSaved(null);
  }, [saved, shown]);
  useEffect(() => {
    if (named) return focusAfterClosingModals(() => line.current);
  }, [named]);
  useEffect(() => () => {
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = null;
  }, []);

  /** A drawer closed without a save: focus goes back to the menu that opened it. */
  function closeDrawer() {
    setDrawer(null);
    if (savingRef.current) {
      savingRef.current = false;
      return;
    }
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = focusAfterClosingModals(() => menu.current);
  }

  const authFailure = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
      return true;
    }
    return false;
  }, [onAccessChange]);

  const dueDates = useCallback(async (signal: AbortSignal): Promise<DueDateDefaults | DueDatesFailure> => {
    try {
      return await loadDueDates(sourceKind, sourceId, signal);
    } catch (error) {
      authFailure(error);
      return dueDatesFailureOf(error);
    }
  }, [authFailure, sourceKind, sourceId]);

  const assign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const key = JSON.stringify([sourceKind, sourceId, choice.ownerMemberId, choice.expectedOwnerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    try {
      const task = await assignTask(access, {
        requestId: request.current.id, sourceKind, sourceId, ...choice,
      });
      request.current = null;
      savingRef.current = true;
      setSaved(stateOf(task));
      onSaved(changesOwnerOnly(choice) ? tVendor("ownerChanged") : tVendor("remediationItemOpened"));
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure, sourceKind, sourceId, onSaved]);

  const readOpenTask = useCallback(async () => {
    try {
      return openTaskOf(await loadSourceTasks(sourceKind, sourceId));
    } catch (error) {
      authFailure(error);
      return undefined;
    }
  }, [authFailure, sourceKind, sourceId]);

  const itemBlock = item ? (
    <NestedWorkItemRow
      factsRef={line}
      state={<RemediationStatusText status={item.status} closedByDecision={item.status === "verified" && Boolean(item.closureNote)} />}
      person={(
        <Person
          person={open && item.unowned ? null : item.owner}
          secondary={tVendor("owner")}
          operator={active && item.unowned && operator ? false : undefined}
          inline
        />
      )}
      due={active ? <DueText date={item.dueOn} state={item.overdue ? "overdue" : "none"} prefix={tVendor("due")} /> : undefined}
      menu={manages && open ? (
        <MoreMenu ref={menu} label={tVendor("moreActionsForTheRemediationItem")} alignment="end" items={[
          { id: "assign", label: tVendor("changeOwner"), onClick: () => { savingRef.current = false; setDrawer("assign"); } },
          { id: "close", label: tVendor("closeItem"), onClick: () => { savingRef.current = false; setDrawer("close"); } },
        ]} />
      ) : undefined}
    >
      {sourceKind === "vendor_finding" && item.status === "fixed" && (
        <Text color="secondary">
          {canVerify
            ? tVendor("verifyFix")
            : tVendor("managementVerifies")}
        </Text>
      )}
      {item.closureNote && <Text type="supporting" color="secondary">{item.closureNote}</Text>}
    </NestedWorkItemRow>
  ) : null;

  const openAction = !item && manages ? (
    <Button label={tVendor("openItem")} variant="ghost" onClick={() => { savingRef.current = false; setDrawer("assign"); }} />
  ) : null;

  return (
    <>
      <ContentStack role="group" aria-label={label}>
        {openAction && children ? (
          <RowWithAction summary={children} action={openAction} />
        ) : (
          <>
            {children}
            {itemBlock ?? (openAction && <Actions>{openAction}</Actions>)}
          </>
        )}
      </ContentStack>
      <OverlayPresence value={manages && drawer === "assign" && (!item || open) ? { task: open ? item : null } : null}>
        {(active) => (
          <AssignTaskDrawer isOpen access={access} task={active.task} onClose={closeDrawer}
            onAssign={assign} readOpenTask={readOpenTask} onOutdated={onOutdated} loadDueDates={dueDates} onAccessChange={onAccessChange} copy={copy} />
        )}
      </OverlayPresence>
      <OverlayPresence value={manages && item && drawer === "close" ? item : null}>
        {(activeItem) => (
          <CloseItemDialog taskId={activeItem.id} subtitle={copy.closeSubtitle} access={access}
            returnFocusFallbackRef={menu} onClose={closeDrawer}
            onAccessChange={onAccessChange}
            onClosed={(closed) => {
              savingRef.current = true;
              setDrawer(null);
              setSaved(stateOf(closed));
              onSaved(tVendor("remediationItemClosed"));
            }} />
        )}
      </OverlayPresence>
    </>
  );
}

/** Records the decision that closes an item, with a required note. */
function CloseItemDialog({ taskId, subtitle, access, returnFocusFallbackRef, onClose, onClosed, onAccessChange }: {
  taskId: string;
  subtitle: string;
  access: WorkspaceAccess;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onClosed: (task: RemediationTask) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<keyof typeof CLOSE_FAILURE | null>(null);

  async function submit() {
    if (busy) return;
    setBusy(true);
    setFailure(null);
    try {
      onClosed(await closeTask(access, taskId, note.trim()));
    } catch (error) {
      setBusy(false);
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        onAccessChange(error);
        return;
      }
      setFailure(error instanceof ApiError && error.status === 409 ? "conflict" : "failed");
    }
  }

  const { showMissing, missingStatus } = useMissingInput(note.trim() ? null : ["note", tVendor("closureRequired")]);
  return (
    <FormDialog title={tVendor("closeItem")} subtitle={subtitle}
      onClose={onClose} onSubmit={() => void submit()} submitLabel={tVendor("closeItem")} isSubmitting={busy}
      onMissing={showMissing} error={failure ? CLOSE_FAILURE[failure] : undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}>
      <TextArea label={tVendor("note")} status={missingStatus("note")} value={note} onChange={setNote} rows={4} isRequired isDisabled={busy} />
    </FormDialog>
  );
}
