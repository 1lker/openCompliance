import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { missingCharactersRefusal } from "../pdf-characters/missingCharacters";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import type { PersonRecord } from "../ui/Person";
import {
  clearPolicyRecordHandoff,
  type PolicyReceipt,
  type PolicyRecordHandoffData,
} from "./policyHandoff";
import { invalidatePolicyData } from "./queries";
import { refusedPlaceholders } from "./templatesTransport";
import {
  knownPublication,
  readPolicy,
  stateOfRevision,
  writePolicy,
  type KnownPublication,
  type PolicyDetail,
  type PolicyRevision,
  type PolicyWrite,
} from "./transport";

export type PolicyAction = "edit_draft" | "revise" | "review" | "publish";
export type PolicyRecordWrite = Exclude<PolicyWrite, { kind: "create" }>;

type Address = {
  id: string;
  minimum: number;
  receipt?: PolicyReceipt;
  publication?: KnownPublication;
};

export type PolicyRecordState =
  | { kind: "missing" }
  | ({ kind: "loading" | "error" | "stale" } & Address)
  | { kind: "ready"; detail: PolicyDetail };

const confirmations: Record<PolicyRecordWrite["kind"], (revision: number) => string> = {
  edit_draft: (revision) => translate("policies.draftUpdated", { value: formatInlineCount(revision) }),
  revise: (revision) => translate("policies.draftSaved", { value: formatInlineCount(revision) }),
  submit: (revision) => translate("policies.revisionSubmitted", { value: formatInlineCount(revision) }),
  review: (revision) => translate("policies.revisionReviewed", { value: formatInlineCount(revision) }),
  publish: (revision) => translate("policies.revisionPublished", { value: formatInlineCount(revision) }),
};

function pinRecordWrite(write: PolicyRecordWrite) {
  return JSON.stringify([
    write.kind,
    write.base.policyId,
    write.base.revision,
    write.kind === "submit"
      ? null
      : write.kind === "publish"
        ? [write.effectiveFrom ?? null, write.nextReviewOn ?? null]
        : write.kind === "review"
          ? write.review
          : [write.draft, write.change ?? null],
  ]);
}

/** Whether a write was refused because someone else saved, sent or decided the policy meanwhile. */
function isPolicyMovedOn(code: string | undefined): boolean {
  return code === "revision_changed"
    || code === "revision_already_reviewed"
    || code === "revision_already_published"
    || code === "revision_not_approved"
    || code === "revision_not_draft";
}

function isTextWrite(write: PolicyRecordWrite): boolean {
  return write.kind === "edit_draft" || write.kind === "revise";
}

function isMissingOrUnreadable(failure: unknown): boolean {
  return isNotFoundError(failure)
    || (failure instanceof ApiError && failure.status === 400)
    || failure instanceof ControlScopeError;
}

export function usePolicyRecord(
  access: WorkspaceAccess,
  sessionKey: string,
  policyId: string | null,
  initialHandoff: PolicyRecordHandoffData | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const { t } = useTranslation("policies-risks-checks");
  const [state, setState] = useState<PolicyRecordState>(() =>
    policyId === null
      ? { kind: "missing" }
      : {
          kind: "loading",
          id: policyId,
          minimum: initialHandoff?.minimum ?? 0,
          receipt: initialHandoff?.receipt,
          publication: initialHandoff?.publication,
        },
  );
  const [action, setAction] = useState<PolicyAction>();
  const [writing, setWriting] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  /** Names the characters the document to sign cannot show, in place of the message of `errorKey`. */
  const [charactersError, setCharactersError] = useState<string>();
  const error = charactersError ?? (errorKey && t(errorKey));
  const [errorCode, setErrorCode] = useState("");
  /** The placeholders the server listed when it refused to submit the open draft. */
  const [refusal, setRefusal] = useState<string[]>();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const toastRef = useRef(toast);
  toastRef.current = toast;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const active = useRef<AbortController | null>(null);
  const writePending = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);
  /** The open form was refused because the policy moved on; closing it reads the whole record again. */
  const outdatedForm = useRef(false);
  const initialAddressRef = useRef<Address | null>(
    policyId === null
      ? null
      : {
          id: policyId,
          minimum: initialHandoff?.minimum ?? 0,
          receipt: initialHandoff?.receipt,
          publication: initialHandoff?.publication,
        },
  );

  const resetInFlight = useCallback(() => {
    active.current?.abort();
    active.current = null;
    writePending.current = false;
    pendingRequest.current = undefined;
    setWriting(false);
    setAction(undefined);
    setErrorKey("");
    setCharactersError(undefined);
    setErrorCode("");
    setRefusal(undefined);
  }, []);

  const reportAuthFailure = useCallback((failure: ApiError) => {
    // A refused save in an open policy drawer: it holds the refusal with what was typed, and the record stays.
    refuseUnlessDeferred(onAccessChangeRef.current, failure, resetInFlight);
  }, [resetInFlight]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    if (isAuthError(failure)) {
      reportAuthFailure(failure);
      return true;
    }
    resetInFlight();
    clearPolicyRecordHandoff(sessionKey, policyId ?? undefined);
    setState({ kind: "missing" });
    return true;
  }, [policyId, reportAuthFailure, resetInFlight, sessionKey]);

  const launch = useCallback((
    operation: (signal: AbortSignal) => Promise<void>,
    onFailure: (failure: unknown) => void,
    mutation = false,
  ) => {
    if (writePending.current) return;
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    writePending.current = mutation;
    setWriting(mutation);
    setErrorKey("");
    setCharactersError(undefined);
    setErrorCode("");
    setRefusal(undefined);
    void operation(controller.signal).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        reportAuthFailure(failure);
        return;
      }
      onFailure(failure);
    }).finally(() => {
      if (active.current === controller) {
        active.current = null;
        writePending.current = false;
        setWriting(false);
      }
    });
  }, [reportAuthFailure]);

  const confirm = useCallback(async (address: Address, signal: AbortSignal) => {
    const detail = await readPolicy(
      access,
      address.id,
      withRequestTimeout(signal),
      address.receipt?.revision,
      address.publication,
    );
    if (signal.aborted) return;
    if (detail.policy.currentRevision < address.minimum) {
      throw new Error(translate("policies.theCurrentPolicyRevisionCouldNotBeConfirmed"));
    }
    clearPolicyRecordHandoff(sessionKey, address.id);
    setState({ kind: "ready", detail });
    if (address.receipt) toastRef.current.done(address.receipt.message);
    return detail;
  }, [access, sessionKey]);

  const load = useCallback((address: Address) => {
    if (writePending.current) return;
    setAction(undefined);
    setState({ ...address, kind: "loading" });
    launch(
      async (signal) => { await confirm(address, signal); },
      (failure) => {
        if (isMissingOrUnreadable(failure)) {
          clearPolicyRecordHandoff(sessionKey, address.id);
          setState({ kind: "missing" });
        } else {
          setState({ ...address, kind: "error" });
        }
      },
    );
  }, [confirm, launch, sessionKey]);

  const loadRef = useRef(load);
  loadRef.current = load;

  useLayoutEffect(() => {
    const address = initialAddressRef.current;
    if (!address) return undefined;
    loadRef.current(address);
    return () => {
      active.current?.abort();
    };
  }, []);

  const receiptPending = (state.kind === "error" || state.kind === "loading") && state.receipt !== undefined;
  const canChoose = state.kind === "ready" && !writing && !receiptPending;

  function submit(write: PolicyRecordWrite) {
    if (!canChoose || writePending.current || state.kind !== "ready") return;
    const current = state.detail.currentRevision;
    const publication = knownPublication(state.detail.lastPublishedRevision);
    if ((write.kind !== "submit" && action !== write.kind) || current !== write.base) return;
    const key = pinRecordWrite(write);
    if (pendingRequest.current?.key !== key) pendingRequest.current = { key, id: createRequestId() };
    const { id: requestId } = pendingRequest.current;
    launch(async (signal) => {
      let revision: PolicyRevision;
      try {
        revision = await writePolicy(access, write, requestId, withRequestTimeout(signal));
      } catch (failure) {
        if (signal.aborted || !isTextWrite(write) || !isPolicyMovedOn(apiErrorCode(failure))) throw failure;
        // Someone else saved, sent or decided this text meanwhile. The form stays open on the policy as it is now.
        let latest: PolicyDetail | undefined;
        try {
          latest = await confirm({ id: current.policyId, minimum: current.revision, publication }, signal);
        } catch (unread) {
          if (signal.aborted || isAuthError(unread)) throw unread;
          setErrorKey("policies.couldNotSaveTheDraftTryAgain");
        }
        if (!latest) return;
        invalidatePolicyData(queryClient, access);
        outdatedForm.current = true;
        pendingRequest.current = undefined;
        const isDraft = stateOfRevision(latest.currentRevision) === "draft";
        setAction(isDraft ? "edit_draft" : "revise");
        if (write.kind === "edit_draft" && !isDraft) setErrorKey("policies.draftMovedOn");
        return;
      }
      if (signal.aborted) return;
      invalidatePolicyData(queryClient, access);
      outdatedForm.current = false;
      pendingRequest.current = undefined;
      const receipt = { revision, message: confirmations[write.kind](revision.revision) };
      const nextPublication = knownPublication(revision) ?? publication;
      const address: Address = { id: revision.policyId, minimum: revision.revision, receipt, publication: nextPublication };
      setAction(undefined);
      setState({ ...address, kind: "loading" });
      try {
        await confirm(address, signal);
      } catch (failure) {
        if (signal.aborted) return;
        if (isAuthError(failure)) {
          reportAuthFailure(failure);
        } else if (isMissingOrUnreadable(failure)) {
          clearPolicyRecordHandoff(sessionKey, address.id);
          setState({ kind: "missing" });
        } else {
          setState({ ...address, kind: "error" });
        }
      }
    }, (failure) => {
      if (isMissingOrUnreadable(failure)) {
        setAction(undefined);
        clearPolicyRecordHandoff(sessionKey, current.policyId);
        setState({ kind: "missing" });
        return;
      }
      const code = apiErrorCode(failure);
      setErrorCode(code ?? "");
      setCharactersError(missingCharactersRefusal(failure));
      const placeholders = refusedPlaceholders(failure);
      if (placeholders) {
        setRefusal(placeholders);
      } else if (code === "request_id_reused") {
        pendingRequest.current = undefined;
        setErrorKey("policies.requestConflict");
      } else if (isPolicyMovedOn(code)) {
        if (write.kind === "review") {
          // The typed reason stays in the open form, where it can be copied; closing it reads the newer version.
          outdatedForm.current = true;
          setErrorKey("shell-home:savedChanges.decideAgain");
          return;
        }
        setAction(undefined);
        setState({
          kind: "stale",
          id: current.policyId,
          // A draft saved in place since it was read keeps its revision number.
          minimum: current.revision + Number(code === "revision_changed" && write.kind !== "submit"),
          publication,
        });
      } else if (code === "independent_approver_required") {
        setErrorKey("policies.authorApproval");
      } else if (code === "effective_date_before_scheduled_revision") {
        setErrorKey("policies.scheduledRevisionDate");
      } else if (code === "revision_limit_reached") {
        setErrorKey("policies.thisPolicyHasReachedItsRevisionLimit");
      } else {
        setErrorKey(
          write.kind === "publish"
            ? "policies.couldNotPublishTheRevisionTryAgain"
            : write.kind === "review"
              ? "policies.couldNotRecordTheReviewTryAgain"
              : "policies.couldNotSaveTheDraftTryAgain",
        );
      }
    }, true);
  }

  return {
    state,
    action,
    writing,
    canChoose,
    error,
    errorCode,
    refusal,
    submit,
    rejectScope,
    retry: () => {
      if (state.kind === "error" || state.kind === "stale") load(state);
    },
    /** Reads the shown policy again, after a change made elsewhere found it changed since it was loaded. */
    reload: () => {
      if (state.kind === "ready") load({ id: state.detail.policy.id, minimum: state.detail.policy.currentRevision });
    },
    /** Shows the owner a confirmed owner change returned, without reading the whole record again. */
    showOwner: (owner: PersonRecord) => {
      setState((current) => (current.kind === "ready"
        ? { kind: "ready", detail: { ...current.detail, policy: { ...current.detail.policy, owner, ownerMemberId: owner.id } } }
        : current));
    },
    /** Shows the policy summary returned by a governance or periodic-review mutation in place. */
    showPolicy: (policy: PolicyDetail["policy"]) => {
      setState((current) => (current.kind === "ready" && current.detail.policy.id === policy.id
        ? { kind: "ready", detail: { ...current.detail, policy } }
        : current));
    },
    start: (next: PolicyAction) => {
      if (state.kind !== "ready" || !canChoose || action) return;
      const revisionState = stateOfRevision(state.detail.currentRevision);
      const scheduled = state.detail.currentRevision.publication !== null;
      if (
        (next === "edit_draft" && revisionState !== "draft")
        || (next === "review" && revisionState !== "draft" && revisionState !== "in_review")
        || (next === "publish" && (revisionState !== "approved" || scheduled))
      ) {
        return;
      }
      setErrorKey("");
      setCharactersError(undefined);
      setErrorCode("");
      setRefusal(undefined);
      setAction(next);
    },
    cancel: () => {
      if (writePending.current) return;
      setErrorKey("");
      setCharactersError(undefined);
      setErrorCode("");
      setRefusal(undefined);
      setAction(undefined);
      if (outdatedForm.current && state.kind === "ready") {
        load({ id: state.detail.policy.id, minimum: state.detail.policy.currentRevision });
      }
      outdatedForm.current = false;
    },
  };
}

export type PolicyRecordController = ReturnType<typeof usePolicyRecord>;
