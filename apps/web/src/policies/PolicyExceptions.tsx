import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { myWorkKeys } from "../my-work/queries";
import { personInSentence } from "../program-scope/ScopeRecords";
import { apiErrorCode } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions, ContentStack, EmptyState, InlineFacts, ListRow, PageFailure, RecordPages, Region, Rows, TightStack,
} from "../ui/layout";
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

/** Whether the exception waits for a decision or is in force. */
export function isOpenException({ state }: PolicyException) {
  return state === "pending" || state === "approved";
}

function PersonOn({ i18nKey, person, date }: { i18nKey: string; person: PersonRecord; date: string }) {
  return (
    <Trans ns="policies-risks-checks" i18nKey={i18nKey}
      components={{ person: <bdi>{personInSentence(person)}</bdi>, date: <DateText value={date} /> }} />
  );
}

function rowFacts(exception: PolicyException): ReactNode[] {
  const { decision, end, state } = exception;
  const dateLabel = state === "expired" ? null : expiryLabel(state);
  return [
    dateLabel && <Fragment key="expires">{dateLabel} <DateText value={exception.expiresOn} /></Fragment>,
    <PersonOn key="proposed" i18nKey="policyExceptions.proposedByOn" person={exception.proposedBy} date={exception.proposedAt} />,
    decision && (
      <PersonOn key="decided" person={decision.decidedBy} date={decision.decidedAt}
        i18nKey={decision.decision === "approved" ? "policyExceptions.approvedByOn" : "policyExceptions.rejectedByOn"} />
    ),
    decision?.singleOperator && translate("exceptions.noIndependentApprover"),
    end && (
      <PersonOn key="ended" person={end.endedBy} date={end.endedAt}
        i18nKey={state === "withdrawn" ? "policyExceptions.withdrawnByOn" : "policyExceptions.endedByOn"} />
    ),
    translate("policies.atRevision", { value: formatInlineCount(exception.policyRevision) }),
    exception.decidableAs === "involved" && translate("policyExceptions.anotherApprover"),
  ].filter(Boolean);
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
      } else if (code === "invalid_expiry_date") {
        setDateError(t("policies.chooseADateAfterTodayUTC"));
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

  function menu(exception: PolicyException) {
    const items: DropdownMenuOption[] = [];
    if (canPropose && !exception.renewed && (exception.state === "approved" || exception.state === "expired")) {
      items.push({ label: t("exceptions.renew"), isDisabled: !canWrite, onClick: () => show({ form: "propose", renews: exception }) });
    }
    if (canManage && exception.state === "approved") {
      items.push({
        label: t("policyExceptions.end"), variant: "destructive", isDisabled: !canWrite, onClick: () => show({ form: "end", exception }),
      });
    }
    if (canManage && exception.state === "pending" && exception.proposedBy.id === access.memberId) {
      items.push({
        label: t("exceptions.withdraw"), variant: "destructive", isDisabled: !canWrite, onClick: () => show({ form: "end", exception }),
      });
    }
    return items.length > 0 ? <MoreMenu label={t("policies.actionsFor", { title: exception.subject.name })} items={items} /> : undefined;
  }

  const mayDecide = (exception: PolicyException) =>
    canDecide && (exception.decidableAs === "independent" || exception.decidableAs === "single_operator");

  return (
    <Region
      title={t("policyExceptions.title")}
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
        {exceptions && exceptions.length > 0 && (
          <Rows aria-label={t("policyExceptions.title")}>
            {exceptions.map((exception) => (
              <ListRow
                key={exception.id}
                title={<bdi>{exception.subject.name}</bdi>}
                status={<ExceptionStateText state={exception.state} proposedAt={exception.proposedAt} expiresAt={exception.expiresOn} />}
                menu={menu(exception)}
                keepsMenuSlot={canManage}
                body={(
                  <TightStack>
                    <InlineFacts items={rowFacts(exception)} />
                    <WrittenText as="p">{exception.reason}</WrittenText>
                    {exception.decision && (
                      <>
                        <Text type="label">{t("exceptions.decisionRationale")}</Text>
                        <WrittenText as="p" color="secondary">{exception.decision.reason}</WrittenText>
                      </>
                    )}
                    {mayDecide(exception) && (
                      <Actions>
                        <Button label={t("exceptions.recordDecision")} variant="secondary" isDisabled={!canWrite || busy}
                          onClick={() => show({ form: "decide", exception })} />
                      </Actions>
                    )}
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        )}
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
              description={pending ? t("exceptions.withdrawHint") : t("policyExceptions.endHint")}
              actionLabel={pending ? t("exceptions.withdraw") : t("policyExceptions.end")}
              actionVariant="destructive" isBusy={busy} error={error || undefined}
              onClose={() => { if (!busy) show(null); }} onConfirm={() => void submit({ kind: "end", exception })} />
          );
        }}
      </OverlayPresence>
    </Region>
  );
}
