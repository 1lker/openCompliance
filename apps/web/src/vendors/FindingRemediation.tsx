import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import AssignTaskDrawer, { type AssignCopy } from "../connector-remediation/AssignTaskDrawer";
import {
  assignTask, closeTask, loadDueDates, type DueDateDefaults, type RemediationTask,
} from "../connector-remediation/transport";
import { failureOf, type Assignment, type WriteFailure } from "../connector-remediation/useConnectorRemediation";
import { createRequestId } from "../external-findings/helpers";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import type { VendorFinding } from "./transport";

const OPEN_COPY: AssignCopy = {
  openTitle: "Open item",
  subtitle: "The owner resolves the vendor finding by the due date.",
  severityDescription: "Sets the default due date, counted from the review date.",
};

const CLOSE_FAILURE: Record<"conflict" | "failed", string> = {
  conflict: "The item changed since you opened it. Close this panel and try again.",
  failed: "The item could not be closed. Try again.",
};

/** What the line of an item shows, so that focus can wait for the state a save produced. */
function stateOf(item: { id: string; status: string; owner: { id: string } | null } | null): string {
  return item ? `${item.id}:${item.status}:${item.owner?.id ?? ""}` : "none";
}

/**
 * A vendor review finding with the remediation item it opened: status, owner and due date, or
 * for an operator the action to open one. An open item can change owner; no check run can close
 * it, so an operator closes it with a note. After a save, and when a link names the item, focus
 * moves to the item's line.
 */
export function FindingRemediation({ finding, access, linked, onSaved, onAccessChange }: {
  finding: VendorFinding;
  access: WorkspaceAccess;
  /** The remediation item a link asked to bring into view. */
  linked: string | null;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [drawer, setDrawer] = useState<"assign" | "close" | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const line = useRef<HTMLElement>(null);
  const request = useRef<{ key: string; id: string } | null>(null);
  const operator = access.role === "operator";
  const item = finding.remediation;
  const open = item?.status === "open";
  const shown = stateOf(item);
  const named = item !== null && item.id === linked;

  // The reload that follows a save replaces the controls, so focus waits for the state it produced.
  useEffect(() => {
    if (saved !== shown) return;
    line.current?.focus();
    setSaved(null);
  }, [saved, shown]);
  useEffect(() => {
    if (named) line.current?.focus();
  }, [named]);

  const authFailure = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
      return true;
    }
    return false;
  }, [onAccessChange]);

  const dueDates = useCallback(async (signal: AbortSignal): Promise<DueDateDefaults | null> => {
    try {
      return await loadDueDates("vendor_finding", finding.id, signal);
    } catch (error) {
      authFailure(error);
      return null;
    }
  }, [authFailure, finding.id]);

  const assign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const key = JSON.stringify([finding.id, choice.ownerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    try {
      const task = await assignTask(access, {
        requestId: request.current.id, sourceKind: "vendor_finding", sourceId: finding.id, ...choice,
      });
      request.current = null;
      setSaved(stateOf(task));
      onSaved(open ? "Owner changed." : "Remediation item opened.");
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure, finding.id, onSaved, open]);

  return (
    <VStack gap={1} role="group" aria-label={finding.title}>
      <Text>
        {finding.title}
        {finding.riskTitle && <Text type="supporting" color="secondary"> · Risk: {finding.riskTitle}</Text>}
      </Text>
      {item ? (
        <VStack gap={1}>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <HStack ref={line} tabIndex={-1} gap={3} vAlign="center" wrap="wrap">
              <Text type="supporting" color="secondary">Remediation item</Text>
              <RemediationStatusText status={item.status} closedByDecision />
              {open && item.unowned ? (
                <HStack gap={2} vAlign="center" wrap="wrap">
                  {item.owner && <Person person={item.owner} secondary="Owner" operator={operator ? false : undefined} />}
                  <LifecycleText kind="remediation" state="needs_owner" />
                </HStack>
              ) : (
                <Person person={item.owner} secondary="Owner" />
              )}
              {open && <DueText date={item.dueOn} state={item.overdue ? "overdue" : "none"} prefix="Due" />}
            </HStack>
            {operator && open && (
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Button label="Change owner" variant="secondary" onClick={() => setDrawer("assign")} />
                <Button label="Close item" variant="secondary" onClick={() => setDrawer("close")} />
              </HStack>
            )}
          </HStack>
          {item.closureNote && <Text type="supporting" color="secondary">{item.closureNote}</Text>}
        </VStack>
      ) : operator && (
        <HStack>
          <Button label="Open item" variant="secondary" onClick={() => setDrawer("assign")} />
        </HStack>
      )}
      {operator && drawer === "assign" && (!item || open) && (
        <AssignTaskDrawer isOpen access={access} task={open ? item : null} onClose={() => setDrawer(null)}
          onAssign={assign} loadDueDates={dueDates} onAccessChange={onAccessChange} copy={OPEN_COPY} />
      )}
      {operator && item && drawer === "close" && (
        <CloseItemDrawer taskId={item.id} access={access} onClose={() => setDrawer(null)}
          onAccessChange={onAccessChange}
          onClosed={(closed) => {
            setDrawer(null);
            setSaved(stateOf(closed));
            onSaved("Remediation item closed.");
          }} />
      )}
    </VStack>
  );
}

/** Records the decision that closes a vendor finding's item, with a required note. */
function CloseItemDrawer({ taskId, access, onClose, onClosed, onAccessChange }: {
  taskId: string;
  access: WorkspaceAccess;
  onClose: () => void;
  onClosed: (task: RemediationTask) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<keyof typeof CLOSE_FAILURE | null>(null);
  const missing = note.trim() ? null : "Write why the item can close.";

  async function submit() {
    if (missing || busy) return;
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

  const dismiss = (next: boolean) => { if (!next && !busy) onClose(); };
  return (
    <Drawer isOpen onOpenChange={dismiss} label="Close item" purpose="form" experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title="Close item" subtitle="No check run can close a vendor finding. Record why it can close."
          onOpenChange={dismiss} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {failure && <Banner status="error" role="alert" title={CLOSE_FAILURE[failure]} />}
              <TextArea label="Note" value={note} onChange={setNote} rows={4} isRequired isDisabled={busy}
                description="Kept with the item and shown on the finding." />
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
              {missing && <Text type="supporting" color="secondary">{missing}</Text>}
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              <Button label="Close item" variant="primary" isDisabled={missing !== null || busy} isLoading={busy}
                onClick={() => void submit()} />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
