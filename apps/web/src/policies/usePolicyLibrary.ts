import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import { refusedPlaceholders } from "./templatesTransport";
import { knownPublication, listPolicies, readPolicy, stateOfRevision, writePolicy, type KnownPublication, type Policy,
  type PolicyDetail, type PolicyRevision, type PolicyWrite } from "./transport";
import { useActionToast } from "../ui/feedback";

type Receipt = { revision: PolicyRevision; message: string };
type Address = { id: string; minimum: number; receipt?: Receipt; publication?: KnownPublication };
type Panel = { kind: "closed" | "new" }
  | ({ kind: "loading" | "error" | "stale" } & Address)
  | { kind: "ready"; detail: PolicyDetail };
export type PolicyAction = "revise" | "review" | "publish";

const confirmations: Record<PolicyWrite["kind"], (revision: number) => string> = {
  create: (revision) => `Draft revision ${revision} saved.`,
  revise: (revision) => `Draft revision ${revision} saved.`,
  submit: (revision) => `Revision ${revision} submitted for review.`,
  review: (revision) => `Review recorded for revision ${revision}.`,
  publish: (revision) => `Revision ${revision} published.`,
};

function pin(write: PolicyWrite) {
  return JSON.stringify(write.kind === "create" ? [write.kind, write.draft]
    : [write.kind, write.base.policyId, write.base.revision, write.kind === "publish" || write.kind === "submit" ? null
      : write.kind === "review" ? write.review : [write.draft, write.change]]);
}

export function usePolicyLibrary(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [panel, setPanel] = useState<Panel>({ kind: "closed" });
  const [action, setAction] = useState<PolicyAction>();
  const [writing, setWriting] = useState(false);
  const [error, setError] = useState("");
  /** The placeholders the server listed when it refused to submit the open draft. */
  const [refusal, setRefusal] = useState<string[]>();
  const toast = useActionToast();
  const active = useRef<AbortController | null>(null);
  const writePending = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const onScopeError = useCallback((failure: unknown) => {
    active.current?.abort();
    active.current = null;
    writePending.current = false;
    pendingRequest.current = undefined;
    setWriting(false);
    setPanel({ kind: "closed" });
    setAction(undefined);
    setError("");
    setRefusal(undefined);
    onAccessChange(failure instanceof ApiError && (failure.status === 401 || failure.status === 403) ? failure : undefined);
  }, [onAccessChange]);
  const read = useCallback((before: string | null, signal: AbortSignal) => listPolicies(access, before, signal), [access]);
  const records = useScopeRecords(read, onScopeError);
  const receiptPending = (panel.kind === "error" || panel.kind === "loading") && panel.receipt !== undefined;
  const canChoose = Boolean(records.page) && records.status !== "loading" && !writing && !receiptPending;

  useLayoutEffect(() => () => active.current?.abort(), []);

  function launch(operation: (signal: AbortSignal) => Promise<void>, onFailure: (failure: unknown) => void, mutation = false) {
    if (writePending.current) return;
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    writePending.current = mutation;
    setWriting(mutation);
    setError("");
    setRefusal(undefined);
    void operation(controller.signal).catch((failure: unknown) => {
      if (!controller.signal.aborted && !records.rejectScope(failure)) onFailure(failure);
    }).finally(() => {
      if (active.current === controller) {
        active.current = null;
        writePending.current = false;
        setWriting(false);
      }
    });
  }

  async function confirm(address: Address, signal: AbortSignal) {
    const detail = await readPolicy(access, address.id, bounded(signal), address.receipt?.revision, address.publication);
    if (signal.aborted) return;
    if (detail.policy.currentRevision < address.minimum) throw new Error("The current policy revision could not be confirmed");
    records.remember(detail.policy);
    setPanel({ kind: "ready", detail });
    if (address.receipt) toast.done(address.receipt.message);
  }

  function load(address: Address) {
    if (writePending.current) return;
    setAction(undefined);
    setPanel({ ...address, kind: "loading" });
    launch((signal) => confirm(address, signal), () => setPanel({ ...address, kind: "error" }));
  }

  function submit(write: PolicyWrite) {
    const current = panel.kind === "ready" ? panel.detail.currentRevision : undefined;
    const publication = panel.kind === "ready" ? knownPublication(panel.detail.lastPublishedRevision) : undefined;
    if (!canChoose || writePending.current) return;
    if (write.kind === "create" ? panel.kind !== "new"
      : (write.kind !== "submit" && action !== write.kind) || current !== write.base) return;
    const key = pin(write);
    if (pendingRequest.current?.key !== key) pendingRequest.current = { key, id: crypto.randomUUID() };
    const { id: requestId } = pendingRequest.current;
    launch(async (signal) => {
      const revision = await writePolicy(access, write, requestId, bounded(signal));
      if (signal.aborted) return;
      pendingRequest.current = undefined;
      const receipt = { revision, message: confirmations[write.kind](revision.revision) };
      const address = { id: revision.policyId, minimum: revision.revision, receipt, publication };
      setAction(undefined);
      setPanel({ ...address, kind: "loading" });
      try {
        await confirm(address, signal);
      } catch (failure) {
        if (!signal.aborted && !records.rejectScope(failure)) setPanel({ ...address, kind: "error" });
      }
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      const placeholders = refusedPlaceholders(failure);
      if (placeholders) {
        if (write.kind === "submit") setRefusal(placeholders);
        else setError(`Replace these placeholders before approving: ${placeholders.join(", ")}.`);
      } else if (code === "request_id_reused") {
        pendingRequest.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else if (current && (code === "revision_changed" || code === "revision_already_reviewed"
        || code === "revision_already_published" || code === "revision_not_approved" || code === "revision_not_draft")) {
        setAction(undefined);
        setPanel({ kind: "stale", id: current.policyId, minimum: current.revision + Number(code === "revision_changed"), publication });
      } else if (code === "independent_approver_required") {
        setError("You wrote this revision. Ask another operator to approve it, or record a single-operator approval.");
      } else if (code === "effective_date_before_scheduled_revision") {
        setError("Choose an effective date on or after the date of the revision already scheduled.");
      } else if (code === "revision_limit_reached") {
        setError("This policy has reached its revision limit.");
      } else {
        setError(write.kind === "publish" ? "Could not publish the revision. Try again."
          : write.kind === "review" ? "Could not record the review. Try again." : "Could not save the draft. Try again.");
      }
    }, true);
  }

  return {
    records, panel, action, writing, canChoose, error, refusal, submit, rejectScope: records.rejectScope,
    select: ({ id, currentRevision, latestPublishedRevision, lastPublishedAt }: Policy) => {
      if (!canChoose) return;
      const prior = "id" in panel && panel.id === id ? panel : undefined;
      const current = panel.kind === "ready" && panel.detail.policy.id === id ? panel.detail : undefined;
      const known = current ? knownPublication(current.lastPublishedRevision) : prior?.publication;
      const pointer = latestPublishedRevision !== null && lastPublishedAt !== null
        ? { revision: latestPublishedRevision, publishedAt: lastPublishedAt } : undefined;
      const publication = known && (!pointer || known.revision >= pointer.revision) ? known : pointer;
      load({ id, minimum: Math.max(currentRevision, prior?.minimum ?? 0, current?.currentRevision.revision ?? 0), publication });
    },
    /** Opens a draft that was just saved outside the library, as the receipt of the write that made it. */
    open: (revision: PolicyRevision, message: string) => load({ id: revision.policyId, minimum: revision.revision, receipt: { revision, message } }),
    retry: () => { if (panel.kind === "error" || panel.kind === "stale") load(panel); },
    create: () => {
      if (!canChoose) return;
      active.current?.abort();
      active.current = null;
      setAction(undefined);
      setError("");
      setRefusal(undefined);
      setPanel({ kind: "new" });
    },
    start: (next: PolicyAction) => {
      if (panel.kind !== "ready" || !canChoose || action) return;
      const state = stateOfRevision(panel.detail.currentRevision);
      const scheduled = panel.detail.currentRevision.publication !== null;
      if ((next === "review" && state !== "draft" && state !== "in_review")
        || (next === "publish" && (state !== "approved" || scheduled))) return;
      setError("");
      setRefusal(undefined);
      setAction(next);
    },
    cancel: () => {
      if (writePending.current) return;
      setError("");
      setAction(undefined);
      if (panel.kind === "new") setPanel({ kind: "closed" });
    },
    close: () => {
      if (writePending.current) return;
      active.current?.abort();
      active.current = null;
      setError("");
      setRefusal(undefined);
      setAction(undefined);
      setPanel({ kind: "closed" });
    },
  };
}
