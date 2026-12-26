import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { mergeSavedChanges, type SavedChange } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { Facts, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { Person } from "../ui/Person";
import { DecidedAccounts } from "./DecidedAccounts";
import { departureText } from "./accountRisk";
import { decisionKey, EarlierDecisions } from "./EarlierDecisions";
import { serviceScopeLabel } from "./serviceAccounts";
import { systemLabel } from "./systems";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  decideAccessAccounts,
  recordAccessDecision,
  recordAccessRemoval,
  recordAccessChange,
  type AccessDecision,
  type AccessReview,
  type AccessReviewAccount,
  type AccessReviewDetail,
} from "./transport";

type DialogProps = {
  access: WorkspaceAccess;
  reviewId: string;
  account: AccessReviewAccount;
  /** How the review names the account: the person for a workspace member, the login otherwise. */
  label: string;
  onClose: () => void;
  onSaved: (detail: AccessReviewDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
  /** The review changed under the dialog, so nothing was saved: reads it again. Undefined when it could not be read. */
  onRefused: () => Promise<AccessReviewDetail | undefined>;
};

/** Runs one write, keeping at most one in flight and dropping its answer once the dialog closed. */
function useWrite() {
  const current = useRef<AbortController | null>(null);
  useEffect(() => () => current.current?.abort(), []);
  return {
    busy: () => current.current !== null,
    start: () => {
      const controller = new AbortController();
      current.current = controller;
      return controller;
    },
    end: (controller: AbortController) => { if (current.current === controller) current.current = null; },
  };
}

/** A decision and its reason merge as one: a colleague's reason never ends up under the person's own decision. */
type DecisionForm = { answer: { decision: AccessDecision | ""; reason: string } };

function decisionForm(account: AccessReviewAccount): DecisionForm {
  return { answer: { decision: account.decision ?? "", reason: account.reason ?? "" } };
}

/** DESIGN.md pattern 11 sibling: a decision dialog with the account’s frozen access details. */
export function DecideAccountDialog({ access, reviewId, account: opened, label, initialDecision, onClose, onSaved, onAuthFailure, onRefused }: DialogProps & {
  /** The decision the row's button named; the dialog opens with it chosen. */
  initialDecision?: AccessDecision;
}) {
  const { t } = useTranslation("access-reviews");
  /** The account as the dialog last read it: a save must not replace a colleague's decision unseen. */
  const [account, setAccount] = useState(opened);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [decision, setDecision] = useState<AccessDecision | "">(initialDecision ?? account.decision ?? "");
  const [reason, setReason] = useState(account.reason ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [isClosed, setIsClosed] = useState(false);
  const [problem, setProblem] = useState<{ decision?: string; reason?: string }>({});
  const write = useWrite();
  const toast = useActionToast();
  const service = account.serviceAccount;
  const departure = departureText(account);

  /** After a save refused for a newer decision: what the person entered stays, beside the decision saved now. */
  function showSavedChanges(saved: AccessReviewAccount) {
    const merged = mergeSavedChanges(decisionForm(account), decisionForm(saved), { answer: { decision, reason } }, [{
      key: "answer",
      label: t("decision"),
      show: ({ answer }) => answer.decision
        && [t(decisionKey(answer.decision, saved)), answer.reason].filter(Boolean).join(" · "),
    }]);
    setAccount(saved);
    setDecision(merged.draft.answer.decision);
    setReason(merged.draft.answer.reason);
    setSavedChanges(merged.changes);
    if (merged.changes.length === 0) setError(t("refusedChanged"));
  }

  function submit() {
    if (write.busy()) return;
    setSavedChanges([]);
    const text = trimProgramText(reason);
    const next: typeof problem = {};
    if (decision === "") next.decision = t("decisionRequired");
    if (decision === "change" && !isValidText(text, TEXT_MAX)) next.reason = t("changeRequired");
    if (decision === "revoke" && !isValidText(text, TEXT_MAX)) next.reason = t("reasonRequired");
    setProblem(next);
    if (next.decision || next.reason || decision === "") return;
    const controller = write.start();
    setBusy(true);
    setError("");
    const input = decision === "revoke"
      ? { accountId: account.id, expectedDecidedAt: account.decidedAt, expectedDeparture: account.departure, decision, reason: text }
      : { accountId: account.id, expectedDecidedAt: account.decidedAt, expectedDeparture: account.departure, decision, ...(text ? { reason: text } : {}) };
    void recordAccessDecision(access, reviewId, input, withRequestTimeout(controller.signal)).then(
      (detail) => {
        if (controller.signal.aborted) return;
        toast.done(decision === "keep" ? t("keptToast") : decision === "change" ? t("changeToast") : t("revokeToast"));
        onSaved(detail);
      },
      async (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "access_review_own_account") setError(t("ownDecision"));
        else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
        else if (failure instanceof ControlScopeError) onAuthFailure();
        else if (failure instanceof ApiError && (failure.status === 404 || failure.status === 409)) {
          const current = await onRefused();
          if (controller.signal.aborted) return;
          const row = current?.accounts.find(({ id }) => id === account.id);
          const isOver = current !== undefined
            && (current.review.status === "completed" || !row || Boolean(row.removedOn ?? row.changedOn));
          if (code === "revision_changed" && row && !isOver) {
            showSavedChanges(row);
            return;
          }
          setIsClosed(isOver);
          setError(t(isOver ? "refusedAccount" : "refusedChanged"));
        } else setError(t("decisionFailed"));
      },
    ).finally(() => {
      write.end(controller);
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("decide")}
      subtitle={label}
      onClose={() => { if (!write.busy()) onClose(); }}
      onSubmit={submit}
      submitLabel={t("save")}
      isSubmitting={busy}
      isSubmitDisabled={isClosed}
      error={error}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges}
          lastChange={account.decidedBy ? { by: account.decidedBy, at: account.decidedAt ?? undefined } : undefined} />
      )}
      {account.earlierDecisions.length > 0 && <TightStack><EarlierDecisions account={account} /></TightStack>}
      {(account.provider || departure) && (
        <Facts placement="peek">
          {departure && (
            <MetadataListItem label={t("accountPerson")}>
              <TightStack>
                <Text>{departure}</Text>
                {account.departure?.hrActive && <Text>{t("personHrActive")}</Text>}
              </TightStack>
            </MetadataListItem>
          )}
          {account.provider && (
            <>
              <MetadataListItem label={t("system")}>
                <Mark kind="connector" id={account.provider} inline>{systemLabel(account.provider)}</Mark>
              </MetadataListItem>
              {account.email && account.email !== account.account && (
                <MetadataListItem label={t("email")}><bdi>{account.email}</bdi></MetadataListItem>
              )}
              <MetadataListItem label={t("groups")}>
                <bdi>{[account.role, ...(account.groups ?? [])].filter(Boolean).join(", ") || t("none")}</bdi>
              </MetadataListItem>
              <MetadataListItem label={t("mfa")}>{account.mfa == null ? t("unknown") : account.mfa ? t("enabled") : t("disabled")}</MetadataListItem>
              {account.lastActivity && <MetadataListItem label={t("lastActive")}><DateText value={account.lastActivity} withTime /></MetadataListItem>}
              {account.fetchedAt && <MetadataListItem label={t("fetched")}><DateText value={account.fetchedAt} withTime /></MetadataListItem>}
            </>
          )}
        </Facts>
      )}
      {service && (
        <Facts placement="peek">
          <MetadataListItem label={t("responsible")}>
            {/* As it stood when the review started: `Left the workspace` if they had already left. */}
            <Person person={{ ...service.responsible, active: service.responsibleActive }} inline />
          </MetadataListItem>
          {service.createdBy.id !== service.responsible.id && (
            <MetadataListItem label={t("createdBy")}><Person person={service.createdBy} inline /></MetadataListItem>
          )}
          <MetadataListItem label={t("firstIssued")}><DateText value={service.createdAt} withTime /></MetadataListItem>
          <MetadataListItem label={t("lastRotated")}>
            {service.lastRotatedAt ? <DateText value={service.lastRotatedAt} withTime /> : t("neverRotated")}
          </MetadataListItem>
          <MetadataListItem label={t("scopes")}>{service.scopes.map(serviceScopeLabel).join(", ")}</MetadataListItem>
          <MetadataListItem label={t("grants")}>
            <bdi>{service.grants.map((grant) => grant.title || grant.id).join(", ") || t("noGrants")}</bdi>
          </MetadataListItem>
          <MetadataListItem label={t("lastUsed")}>
            {account.lastActivity ? <DateText value={account.lastActivity} withTime /> : t("neverUsed")}
          </MetadataListItem>
        </Facts>
      )}
      <RadioList
        label={t("decision")}
        value={decision}
        isDisabled={busy}
        status={problem.decision ? { type: "error", message: problem.decision } : undefined}
        onChange={(value) => setDecision(value === "keep" || value === "change" || value === "revoke" ? value : "")}
      >
        <RadioListItem value="keep" label={t("keep")} />
        <RadioListItem value="change" label={service ? t("reassign") : t("change")} />
        <RadioListItem value="revoke" label={t("remove")} />
      </RadioList>
      <TextArea
        label={decision === "change" ? (service ? t("reassignPrompt") : t("changePrompt")) : t("reason")}
        isOptional={decision !== "revoke" && decision !== "change"}
        value={reason}
        onChange={setReason}
        isDisabled={busy}
        status={problem.reason ? { type: "error", message: problem.reason } : undefined}
      />
    </FormDialog>
  );
}

const SEVERAL_TITLE: Readonly<Record<AccessDecision, string>> = {
  keep: "keepSeveral", change: "changeSeveral", revoke: "removeSeveral",
};
const SEVERAL_SAVED: Readonly<Record<AccessDecision, string>> = {
  keep: "keptMany", change: "changeMany", revoke: "removeMany",
};

/**
 * One decision and one reason for the accounts selected in an open review; each account keeps them as its own. When some
 * were decided elsewhere meanwhile, the server saves none: they leave the list, and the reason stays for the rest.
 */
export function DecideSeveralDialog({ access, review, accounts: selected, decision, onClose, onSaved, onAuthFailure, onRefused }: Omit<DialogProps, "reviewId" | "account" | "label"> & {
  review: AccessReview;
  accounts: readonly AccessReviewAccount[];
  decision: AccessDecision;
}) {
  const { t } = useTranslation("access-reviews");
  const [accounts, setAccounts] = useState(selected);
  const [isClosed, setIsClosed] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problem, setProblem] = useState<string>();
  const write = useWrite();
  const toast = useActionToast();
  const total = { count: accounts.length, formattedCount: formatCount(accounts.length) };

  function submit() {
    if (write.busy()) return;
    const text = trimProgramText(reason);
    const isMissing = decision !== "keep" && !isValidText(text, TEXT_MAX);
    setProblem(isMissing ? t(decision === "change" ? "changeRequired" : "reasonRequired") : undefined);
    if (isMissing) return;
    const controller = write.start();
    setBusy(true);
    setError("");
    const input = { accountIds: accounts.map(({ id }) => id), decision, ...(text ? { reason: text } : {}) };
    void decideAccessAccounts(access, review.id, input, withRequestTimeout(controller.signal)).then(
      (detail) => {
        if (controller.signal.aborted) return;
        toast.done(t(SEVERAL_SAVED[decision], total));
        onSaved(detail);
      },
      async (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "access_review_own_account") setError(t("ownDecision"));
        else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
        else if (failure instanceof ControlScopeError) onAuthFailure();
        else if (failure instanceof ApiError && (failure.status === 404 || failure.status === 409)) {
          const current = await onRefused();
          if (controller.signal.aborted) return;
          // An earlier press may have saved while its answer was lost. The server saves all or none, so this decision
          // on every account is that one.
          const mine = new Set(current?.accounts.filter((row) => row.decidedBy?.id === access.memberId
            && row.decision === decision && (row.reason ?? "") === text).map(({ id }) => id));
          if (current && accounts.every(({ id }) => mine.has(id))) {
            toast.done(t(SEVERAL_SAVED[decision], total));
            onSaved(current);
            return;
          }
          const waiting = new Set(current?.review.status === "in_review"
            ? current.accounts.filter(({ state }) => state === "to_decide").map(({ id }) => id) : []);
          const rest = current ? accounts.filter(({ id }) => waiting.has(id)) : accounts;
          const gone = accounts.length - rest.length;
          // With none left the list stays as it was, beside the text that says so.
          setIsClosed(rest.length === 0);
          if (rest.length > 0) setAccounts(rest);
          setError(rest.length === 0 ? t("refusedAll")
            : gone > 0 ? t("refusedSome", { count: gone, formattedCount: formatCount(gone) }) : t("refusedChanged"));
        } else setError(t("decisionFailed"));
      },
    ).finally(() => {
      write.end(controller);
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t(SEVERAL_TITLE[decision], total)}
      onClose={() => { if (!write.busy()) onClose(); }}
      onSubmit={submit}
      submitLabel={t("save")}
      isSubmitting={busy}
      isSubmitDisabled={isClosed}
      error={error}
    >
      <TextArea
        label={t(decision === "change" ? "changePrompt" : "reason")}
        description={t("severalReason")}
        isOptional={decision === "keep"}
        value={reason}
        onChange={setReason}
        isDisabled={busy}
        status={problem ? { type: "error", message: problem } : undefined}
      />
      <DecidedAccounts review={review} accounts={accounts} />
    </FormDialog>
  );
}

/** Record the date and ticket for an applied change or removal. */
export function RecordCompletionDialog({ access, reviewId, account, label, onClose, onSaved, onAuthFailure, onRefused }: DialogProps) {
  const { t } = useTranslation("access-reviews");
  const change = account.decision === "change";
  const action = change ? t("recordChange") : t("recordRemoval");
  const [completedOn, setCompletedOn] = useState<ISODateString>();
  const [reference, setReference] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [isClosed, setIsClosed] = useState(false);
  const [problem, setProblem] = useState<{ completedOn?: string; reference?: string }>({});
  const write = useWrite();
  const toast = useActionToast();

  function submit() {
    if (write.busy()) return;
    const text = trimProgramText(reference);
    const next: typeof problem = {};
    if (!isControlDate(completedOn)) next.completedOn = t("dateRequired");
    if (!isValidText(text, TITLE_MAX) || text.includes("\n")) next.reference = t("referenceRequired");
    setProblem(next);
    if (next.completedOn || next.reference || !completedOn) return;
    const controller = write.start();
    setBusy(true);
    setError("");
    const signal = withRequestTimeout(controller.signal);
    const result = change
      ? recordAccessChange(access, reviewId, { accountId: account.id, changedOn: completedOn, reference: text }, signal)
      : recordAccessRemoval(access, reviewId, { accountId: account.id, removedOn: completedOn, reference: text }, signal);
    void result.then(
      (detail) => {
        if (controller.signal.aborted) return;
        toast.done(change ? t("completedToast") : t("removedToast"));
        onSaved(detail);
      },
      async (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (code === "access_review_own_account") setError(t("ownCompletion"));
        else if (code === "second_person_required") setError(t("secondPersonRecords"));
        else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
        else if (failure instanceof ControlScopeError) onAuthFailure();
        else if (failure instanceof ApiError && (failure.status === 404 || failure.status === 409)) {
          const current = await onRefused();
          if (controller.signal.aborted) return;
          const row = current?.accounts.find(({ id }) => id === account.id);
          const isOver = current !== undefined && (current.review.status === "completed" || !row
            || row.decision !== account.decision || Boolean(row.removedOn ?? row.changedOn));
          setIsClosed(isOver);
          setError(t(isOver ? "refusedStep" : "refusedChanged"));
        } else if (failure instanceof ApiError && failure.status === 400) {
          setProblem({ completedOn: t("dateRange") });
        } else setError(t("completionFailed"));
      },
    ).finally(() => {
      write.end(controller);
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={action}
      subtitle={label}
      onClose={() => { if (!write.busy()) onClose(); }}
      onSubmit={submit}
      submitLabel={action}
      isSubmitting={busy}
      isSubmitDisabled={isClosed}
      error={error}
    >
      {change && <TextArea label={t("requestedChange")} value={account.reason ?? ""} isDisabled />}
      <DateField
        label={change ? t("changedOn") : t("removedOn")}
        value={completedOn}
        onChange={setCompletedOn}
        isDisabled={busy}
        status={problem.completedOn ? { type: "error", message: problem.completedOn } : undefined}
      />
      <TextInput
        label={t("ticket")}
        value={reference}
        onChange={setReference}
        isDisabled={busy}
        status={problem.reference ? { type: "error", message: problem.reference } : undefined}
      />
    </FormDialog>
  );
}
