import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { formatInlineCount, formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import { myWorkKeys } from "../my-work/queries";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { apiErrorCode } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions, ContentStack, EmptyState, InlineFacts, PageFailure, RecordPages, Region, Timeline, TimelineEntry,
} from "../ui/layout";
import { DecisionFlags, DecisionGroup, DecisionRow, DecisionValue } from "../ui/layout/DecisionRows";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { PersonRecord } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import PolicyExceptionDecisionForm from "./PolicyExceptionDecisionForm";
import PolicyExceptionForm from "./PolicyExceptionForm";
import {
  decidePolicyException, endPolicyException, listPolicyExceptions, proposePolicyException,
  type PolicyException, type PolicyExceptionDecisionInput, type PolicyExceptionPage, type PolicyExceptionProposal,
} from "./exceptionsTransport";
import { policyLinkKeys } from "./queries";
import type { Policy } from "./transport";

type Open =
  | { form: "propose"; renews?: PolicyException }
  | { form: "decide"; exception: PolicyException }
  | { form: "end"; exception: PolicyException };
type Write =
  | { kind: "propose"; proposal: PolicyExceptionProposal }
  | { kind: "decide"; exception: PolicyException; input: PolicyExceptionDecisionInput }
  | { kind: "end"; exception: PolicyException };

/** What the server refused because the exception, or the policy, is no longer as the list shows it. */
const STALE: ReadonlySet<string> = new Set([
  "exception_already_decided", "exception_withdrawn", "exception_expired", "exception_already_renewed",
  "not_exception_proposer", "policy_retired", "policy_revision_not_in_force",
]);

/** The policy's exceptions by page, those waiting or in force first. The tab's count reads the same pages. */
export function usePolicyExceptions(
  access: WorkspaceAccess, policyId: string, onAccessError?: (failure: unknown) => void, enabled = true,
) {
  return usePagedRecordsQuery<PolicyException, PolicyExceptionPage>(
    policyLinkKeys.exceptions(access, policyId),
    (before, signal) => listPolicyExceptions(access, policyId, before, signal),
    onAccessError,
    { enabled, serverOrder: true, numbered: true },
  );
}

/** Whether the exception waits for a decision or is in force. A retired policy leaves nothing to be exempt from. */
export function isOpenException({ state }: PolicyException, { retiredAt }: Pick<Policy, "retiredAt">) {
  return retiredAt === null && (state === "pending" || state === "approved");
}

function PersonOn({ i18nKey, person, date }: { i18nKey: string; person: PersonRecord; date: string }) {
  return (
    <Trans ns="policies-risks-checks" i18nKey={i18nKey}
      components={{ person: <bdi>{personInSentence(person)}</bdi>, date: <DateText value={date} /> }} />
  );
}

/** Where an exception stands for its reader: it waits, it is in force, or it is over. */
const GROUPS = [
  { key: "waiting", title: "policyExceptions.waitingGroup" },
  { key: "inForce", title: "policyExceptions.inForceGroup" },
  { key: "ended", title: "policyExceptions.endedGroup" },
] as const;

function groupOf(exception: PolicyException, policy: Policy): (typeof GROUPS)[number]["key"] {
  if (!isOpenException(exception, policy)) return "ended";
  return exception.state === "pending" ? "waiting" : "inForce";
}

/** The last thing somebody did about the exception, and when. */
function LastStep({ exception }: { exception: PolicyException }) {
  const { decision, end, state } = exception;
  if (end) {
    return (
      <PersonOn i18nKey={state === "withdrawn" ? "policyExceptions.withdrawnByOn" : "policyExceptions.endedByOn"}
        person={end.endedBy} date={end.endedAt} />
    );
  }
  if (decision) {
    return (
      <PersonOn i18nKey={decision.decision === "approved" ? "policyExceptions.approvedByOn" : "policyExceptions.rejectedByOn"}
        person={decision.decidedBy} date={decision.decidedAt} />
    );
  }
  return <PersonOn i18nKey="policyExceptions.proposedByOn" person={exception.proposedBy} date={exception.proposedAt} />;
}

/** What a reader must see without opening the row. */
function warnings({ decision, decidableAs, subject }: PolicyException, retired: boolean): string[] {
  return [
    ...(decision?.singleOperator ? [translate("exceptions.noIndependentApprover")] : []),
    ...(decidableAs === "involved" && !retired ? [translate("policyExceptions.anotherApprover")] : []),
    ...(subject.personLeft ? [translate("policyExceptions.personLeft")] : []),
  ];
}

/** The course of an exception, newest first: its early end, the decision with its reason, and its proposal. */
function Course({ exception }: { exception: PolicyException }) {
  const { t } = useTranslation("policies-risks-checks");
  const { decision, end } = exception;
  const isApproval = decision?.decision === "approved";
  return (
    <Timeline aria-label={t("policyExceptions.title")}>
      {end && (
        <TimelineEntry icon="oc:withdrawn"
          title={t(exception.state === "withdrawn" ? "policyExceptions.withdrawn" : "policyExceptions.ended")}
          at={<DateText value={end.endedAt} withTime />} by={[<MemberPerson key="who" person={end.endedBy} inline />]} />
      )}
      {decision && (
        <TimelineEntry icon={isApproval ? "oc:approved" : "oc:withdrawn"} tone={isApproval ? "success" : "warning"}
          title={t(isApproval ? "policyExceptions.approved" : "policyExceptions.rejected")}
          at={<DateText value={decision.decidedAt} withTime />} by={[<MemberPerson key="who" person={decision.decidedBy} inline />]}>
          <WrittenText as="p">{decision.reason}</WrittenText>
        </TimelineEntry>
      )}
      <TimelineEntry icon="oc:add" title={t("policyExceptions.proposed")}
        at={<DateText value={exception.proposedAt} withTime />} by={[<MemberPerson key="who" person={exception.proposedBy} inline />]}>
        <InlineFacts items={[
          t("policies.numberedRevision", { value: formatInlineCount(exception.policyRevision) }),
          <Fragment key="until">{t("exceptions.requestedUntil")} <DateText value={exception.expiresOn} /></Fragment>,
        ]} />
      </TimelineEntry>
    </Timeline>
  );
}

/** Who or what need not follow the policy, why, until when, and who approved it. */
export default function PolicyExceptions({ access, policy, canWrite, onAccessError }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const records = usePolicyExceptions(access, policy.id, onAccessError);
  const [open, setOpen] = useState<Open | null>(null);
  const [error, setError] = useState("");
  const [dateError, setDateError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const lifetime = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const save = useMutation({
    mutationFn: ({ write, requestId, signal }: { write: Write; requestId: string; signal: AbortSignal }) => {
      if (write.kind === "propose") return proposePolicyException(access, policy.id, write.proposal, requestId, signal);
      if (write.kind === "decide") return decidePolicyException(access, write.exception, write.input, requestId, signal);
      return endPolicyException(access, write.exception, requestId, signal);
    },
  });
  const busy = save.isPending;
  const retired = policy.retiredAt !== null;
  const canManage = reachesSection(access, "proposePolicyException") && !retired;
  const canDecide = reachesSection(access, "decidePolicyException") && !retired;
  const canAdminister = reachesSection(access, "administerWorkspace");
  const canPropose = canManage && policy.inForceRevision !== null;
  const exceptions = records.page?.items;
  const limits = records.sourcePage as PolicyExceptionPage | undefined;

  function show(next: Open | null) {
    setError("");
    setDateError("");
    request.current = undefined;
    setOpen(next);
  }

  /** Where an exception stands decides its place in the list, so the pages are read again after every change. */
  function readAgain() {
    void queryClient.invalidateQueries({ queryKey: policyLinkKeys.exceptions(access, policy.id), exact: true });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  }

  async function submit(write: Write) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy) return;
    const key = JSON.stringify(write);
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    setError("");
    setDateError("");
    try {
      const saved = await save.mutateAsync({ write, requestId: request.current.id, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      show(null);
      readAgain();
      toast.done(write.kind === "propose"
        ? t(write.proposal.renewsExceptionId ? "exceptions.renewalRecorded" : "exceptions.proposalRecorded")
        : write.kind === "decide" ? t("exceptions.decisionRecorded")
          : t(saved.state === "withdrawn" ? "exceptions.withdrawn" : "policyExceptions.endedToast"));
    } catch (failure) {
      if (signal.aborted) return;
      const code = apiErrorCode(failure);
      if (code === "independent_approver_required") {
        setError(t("policyExceptions.anotherApprover"));
        readAgain();
      } else if (code !== undefined && STALE.has(code)) {
        show(null);
        readAgain();
        toast.failed(t("policyExceptions.changed"));
      } else if (code === "exempt_person_unavailable") {
        setError(t("policyExceptions.personUnavailable"));
        readAgain();
      } else if (code === "invalid_expiry_date") {
        const renews = open?.form === "propose" ? open.renews : undefined;
        setDateError(renews ? t("policyExceptions.afterEarlier", { date: formatInlineDate(renews.expiresOn) })
          : t("policies.chooseADateAfterTodayUTC"));
      } else if (code === "expiry_beyond_maximum") {
        const months = limits?.maximumMonths;
        setDateError(months ? t("exceptions.chooseExpiry", { count: months, value: formatInlineCount(months) }) : t("exceptions.earlierExpiry"));
      } else if (records.rejectScope(failure)) {
        if (write.kind === "end") show(null);
      } else {
        if (code === "request_id_reused") request.current = undefined;
        setError(t(code === "request_id_reused" ? "exceptions.requestConflict"
          : write.kind !== "end" ? "exceptions.saveFailed"
            : write.exception.state === "pending" ? "exceptions.withdrawFailed" : "policyExceptions.endFailed"));
      }
    }
  }

  /** What a program manager may do about the exception besides deciding it, at the end of its course. */
  function followUps(exception: PolicyException) {
    const { state, renewed, subject, proposedBy } = exception;
    const canRenew = canPropose && !renewed && !subject.personLeft && (state === "approved" || state === "expired");
    const canEnd = canManage && state === "approved";
    const canWithdraw = canManage && state === "pending" && (canAdminister || proposedBy.id === access.memberId);
    if (!canRenew && !canEnd && !canWithdraw) return null;
    return (
      <Actions>
        {canRenew && (
          <Button label={t("exceptions.renew")} variant="secondary" isDisabled={!canWrite || busy}
            onClick={() => show({ form: "propose", renews: exception })} />
        )}
        {(canEnd || canWithdraw) && (
          <Button label={t(canEnd ? "policyExceptions.end" : "exceptions.withdraw")} variant="secondary" isDisabled={!canWrite || busy}
            onClick={() => show({ form: "end", exception })} />
        )}
      </Actions>
    );
  }

  const mayDecide = (exception: PolicyException) =>
    canDecide && (exception.decidableAs === "independent" || exception.decidableAs === "single_operator");

  /** One exception. Where a row of its group has a decision to record, each keeps the room for the button. */
  function row(exception: PolicyException, hasDecision: boolean) {
    const { state, subject } = exception;
    const overByRetirement = retired && (state === "pending" || state === "approved");
    const dateLabel = state === "expired" || overByRetirement ? null : expiryLabel(state);
    return (
      <DecisionRow
        key={exception.id}
        person={subject.personId === null ? undefined : subject.name}
        isThing={subject.personId === null}
        title={<bdi>{subject.name}</bdi>}
        holds={dateLabel && <DecisionValue>{dateLabel} <DateText value={exception.expiresOn} /></DecisionValue>}
        text={<WrittenText as="p">{exception.reason}</WrittenText>}
        note={(
          <>
            {(state === "expired" || state === "lapsed") && (
              <ExceptionStateText state={state} expiresAt={exception.expiresOn} />
            )}
            {overByRetirement && <DecisionValue>{t("policies.thisPolicyIsRetired")}</DecisionValue>}
            <DecisionValue><LastStep exception={exception} /></DecisionValue>
            <DecisionFlags reasons={warnings(exception, retired)} />
          </>
        )}
        end={hasDecision ? mayDecide(exception) && (
          <Button label={t("exceptions.recordDecision")} variant="secondary" isDisabled={!canWrite || busy}
            onClick={() => show({ form: "decide", exception })} />
        ) : undefined}
        details={<ContentStack><Course exception={exception} />{followUps(exception)}</ContentStack>}
      />
    );
  }

  return (
    <Region
      title={t("policyExceptions.title")}
      isTitleHidden
      actions={canPropose && (
        <Button label={t("exceptions.propose")} variant="secondary" isDisabled={!canWrite || !limits || busy}
          onClick={() => show({ form: "propose" })} />
      )}
    >
      <ContentStack>
        {records.status === "loading" && !exceptions && <RegionSkeleton label={t("exceptions.loadingList")} rows={2} />}
        {records.status === "error" && (
          <PageFailure kind="load" title={t("exceptions.listFailed")} onRetry={() => records.load()} />
        )}
        {exceptions?.length === 0 && (
          <EmptyState variant="first-use" placement="region"
            hint={retired ? t("policies.thisPolicyIsRetired")
              : policy.inForceRevision === null ? t("policyExceptions.notInForce") : t("policyExceptions.hint")}>
            {t("policyExceptions.none")}
          </EmptyState>
        )}
        {exceptions && GROUPS.map(({ key, title }) => {
          const rows = exceptions.filter((exception) => groupOf(exception, policy) === key);
          return rows.length > 0 && (
            <DecisionGroup key={key} title={t(title)} count={records.pageNumber > 1 || records.hasNext ? undefined : rows.length}>
              {rows.map((exception) => row(exception, rows.some(mayDecide)))}
            </DecisionGroup>
          );
        })}
        {exceptions && (records.pageNumber > 1 || records.hasNext) && (
          <RecordPages label={t("exceptions.pages")} page={records.pageNumber} hasMore={records.hasNext}
            pageSize={REGISTER_PAGE_SIZE} itemCount={exceptions.length} isDisabled={records.busy} onChange={records.goTo}
            failure={records.pageFailed
              ? { title: t("exceptions.pageFailed"), onRetry: records.retryPage, isRetrying: records.busy } : undefined} />
        )}
      </ContentStack>
      <OverlayPresence value={open?.form === "propose" && limits ? { ...open, limits } : null}>
        {(active) => (
          <PolicyExceptionForm access={access} policyTitle={policy.title} renews={active.renews} limits={active.limits}
            busy={busy} error={error} dateError={dateError} onScopeError={records.rejectScope}
            onSave={(proposal) => void submit({ kind: "propose", proposal })} onClose={() => show(null)} />
        )}
      </OverlayPresence>
      <OverlayPresence value={open?.form === "decide" ? open.exception : null}>
        {(exception) => (
          <PolicyExceptionDecisionForm exception={exception} policyTitle={policy.title} busy={busy} error={error}
            onSave={(input) => void submit({ kind: "decide", exception, input })} onClose={() => show(null)} />
        )}
      </OverlayPresence>
      <OverlayPresence value={open?.form === "end" ? open.exception : null}>
        {(exception) => {
          const pending = exception.state === "pending";
          return (
            <ConfirmDialog isOpen
              title={pending ? t("exceptions.withdrawTitle") : t("policyExceptions.endTitle", { name: exception.subject.name })}
              description={pending ? t("exceptions.withdrawHint") : t("policyExceptions.endHint", { name: exception.subject.name })}
              actionLabel={pending ? t("exceptions.withdraw") : t("policyExceptions.end")}
              actionVariant="destructive" isBusy={busy} error={error || undefined}
              onClose={() => { if (!busy) show(null); }} onConfirm={() => void submit({ kind: "end", exception })} />
          );
        }}
      </OverlayPresence>
    </Region>
  );
}
