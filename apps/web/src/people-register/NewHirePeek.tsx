import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { engagementHref } from "../audit-engagements/helpers";
import { ControlScopeError } from "../controls/transport";
import { acceptedFiles, formatBytes } from "../evidence-documents/transport";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, PageFailure } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DISMISS_REASON_MAX, REFERENCE_MAX } from "./constants";
import {
  confirmStep,
  dismissNewHire,
  hasStarted,
  progressText,
  stepName,
  withdrawStep,
  type NewHireRecord,
  type NewHireStep,
} from "./newHiresTransport";
import { PeopleStatus } from "./PeopleStatus";
import { contactLine } from "./PersonParts";
import { peopleKeys, rememberNewHires } from "./queries";
import { peopleHref } from "./route";
import { todayUtc } from "./today";
import { NewHireChanges } from "./NewHireChanges";
import NewHireChecklist from "./NewHireChecklist";
import { useProofDocument } from "./useProofDocument";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";
import { fileScanRefusal } from "../shared/fileScan";

type Opened = { kind: "confirm" | "withdraw"; step: NewHireStep } | { kind: "dismiss" };

/**
 * A new hire over the New hires tab (DESIGN.md section 1.2, peek): when they started, then their whole checklist as one
 * list, what is not done first, each step with its proof or what is missing. Screening, device and the team's own
 * steps can be marked done by hand with a day, a reference and a file as proof; a wrong confirmation is withdrawn.
 * Policies and trainings are done by the person, so their rows lead to the person's record. `readOnly` is the checklist
 * as an audit sample shows it. What was changed after it was given is listed under it for both.
 */
export default function NewHirePeek({
  access, record, loading, onClose, onPrevious, onNext, hasNavigation, onScopeError, onRetry, readOnly = false,
}: {
  access: WorkspaceAccess;
  record: NewHireRecord | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  onScopeError: (failure: unknown) => void;
  /** Reads the checklist again after a read that failed; left out when they are simply not on the list. */
  onRetry?: () => void;
  readOnly?: boolean;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [completedOn, setCompletedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const proofFile = useProofDocument(access, { isAsking: opened?.kind === "confirm", isAllowed: !readOnly });
  const { file, limits } = proofFile;
  const fileProblem = limits && proofFile.isTooLarge
    ? t("leaverPeek.proofTooLarge", { size: formatBytes(limits.maxBytes) }) : undefined;
  const close = () => { setOpened(null); setError(""); proofFile.reset(); };
  const start = (next: Opened) => {
    setError("");
    setCompletedOn(todayUtc());
    setReference("");
    setReason("");
    proofFile.reset();
    setOpened(next);
  };

  const fail = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      onScopeError(failure);
      closeAfterRefusal(failure, () => setOpened(null));
      return;
    }
    const code = apiErrorCode(failure);
    setError(code === "new_hire_date_invalid" ? t("leaverPeek.invalidDate")
      : code === "new_hire_self_confirmation" ? t("newHires.ownStep")
        : code === "new_hire_own_checklist" ? t("newHires.ownChecklist")
        : code === "new_hire_already_confirmed" ? t("newHires.alreadyDone")
          : code === "document_type_not_allowed" || code === "document_too_large" ? t("leaverPeek.proofRefused")
            : isNotFoundError(failure) ? t("newHires.stepGone") : fileScanRefusal(failure) ?? fallback);
  };

  const confirm = useMutation({
    mutationFn: async ({ record, step, signal }: { record: NewHireRecord; step: NewHireStep; signal: AbortSignal }) => {
      const documentIds = await proofFile.store(
        t("newHires.proofTitle", { person: record.person.displayName, item: stepName(step) }), signal);
      return confirmStep(access, record.id,
        { stepKey: step.key, completedOn: completedOn ?? todayUtc(), reference: reference.trim(), documentIds },
        withRequestTimeout(signal));
    },
    onSuccess: (saved) => {
      remember(saved);
      toast.done(t("newHires.stepDone"));
      close();
    },
    onError: (failure) => fail(failure, t("newHires.couldNotMarkDone")),
  });
  const withdraw = useMutation({
    mutationFn: ({ id, confirmationId }: { id: string; confirmationId: string }) =>
      withdrawStep(access, id, confirmationId, withRequestTimeout(new AbortController().signal)),
    onSuccess: (saved) => {
      remember(saved);
      toast.done(t("leaverPeek.confirmationWithdrawn"));
      close();
    },
    onError: (failure) => fail(failure, t("leaverPeek.couldNotWithdrawTheConfirmationTryAgain")),
  });
  const dismiss = useMutation({
    mutationFn: (id: string) => dismissNewHire(access, id, reason.trim(), withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.newHires(access) });
      toast.done(t("newHires.dismissed"));
      close();
      onClose();
    },
    onError: (failure) => fail(failure, t("newHires.couldNotDismiss")),
  });
  function remember(saved: NewHireRecord) {
    rememberNewHires(queryClient, access, { record: saved });
  }

  const { showMissing, missingStatus } = useMissingInput(opened?.kind === "dismiss" ? (reason.trim() ? null : ["reason", t("newHires.reasonNeeded")])
    : opened?.kind !== "confirm" ? null
    : !completedOn ? ["day", t("leaverPeek.enterTheCompletionDate")]
      : opened.step.evidenceRequired && !reference.trim() ? ["reference", t("leaverPeek.referenceRequired")]
        : reference.trim().length > REFERENCE_MAX ? ["reference", t("leaverPeek.keepTheReferenceTo300Characters")]
          : fileProblem ? ["file", fileProblem] : null, opened);
  return (
    <>
      <PeekPanel
        title={record?.person.displayName ?? t("newHires.newHire")}
        subtitle={record && contactLine(record.person)}
        isOpen={opened === null}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={record?.id}
        headerEndContent={record && !readOnly && (
          <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name: record.person.displayName })} items={[
            { label: t("newHires.openPerson"), href: peopleHref({ q: record.person.email ?? record.person.displayName, status: "all", peek: record.person.id }) },
            { label: t("newHires.notANewHire"), onClick: () => start({ kind: "dismiss" }) },
          ]} />
        )}
      >
        {loading ? (
          <RegionSkeleton label={t("newHires.loadingOne")} rows={5} />
        ) : !record && onRetry ? (
          <PageFailure kind="load" title={t("newHires.couldNotLoadOne")} onRetry={onRetry} />
        ) : !record ? (
          <PageFailure kind="denied" title={t("newHires.missing")} description={t("leaverPeek.changeFilters")} />
        ) : (
          <>
            <Facts placement="peek" items={[
              { label: t("newHires.onboarding"), value: <PeopleStatus kind="new_hire" state={record.state} detail={progressText(record)} /> },
              { label: hasStarted(record) ? t("newHires.started") : t("newHires.starts"), value: <DateText value={record.startOn} /> },
              { label: t("leaverPeek.left"), value: record.leftOn ? <DateText value={record.leftOn} /> : undefined },
              { label: t("newHires.addedBy"), value: record.addedBy ? personFact(record.addedBy) : undefined },
              {
                label: t("leaverPeek.auditSample"),
                value: record.samples.length > 0 ? (
                  <InlineFacts items={record.samples.map((sample) => readOnly
                    ? <bdi key={sample.engagementId}>{sample.engagementTitle}</bdi>
                    : <Link key={sample.engagementId} href={engagementHref({ engagementId: sample.engagementId })} color="inherit"><bdi>{sample.engagementTitle}</bdi></Link>)} />
                ) : undefined,
              },
            ]} />
            <PeekBlock title={t("newHires.checklist")}>
              <NewHireChecklist record={record} readOnly={readOnly}
                onConfirm={(step) => start({ kind: "confirm", step })} onWithdraw={(step) => start({ kind: "withdraw", step })} />
            </PeekBlock>
            {record.dateChanges.length + record.dismissals.length > 0 && (
              <PeekBlock title={t("newHires.changes")}><NewHireChanges record={record} /></PeekBlock>
            )}
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "confirm" ? opened.step : null}>
        {(step) => (
          <FormDrawer
            title={t("newHires.markDone")}
            subtitle={t("leaverPeek.confirmTitle", { person: record?.person.displayName ?? "", item: stepName(step) })}
            onClose={close}
            onSubmit={() => record && confirm.mutate({ record, step, signal: new AbortController().signal })}
            submitLabel={t("newHires.markDone")}
            isSubmitting={confirm.isPending}
            isDirty={Boolean(reference.trim() || file)}
            onMissing={showMissing}
            error={error || undefined}
          >
            <DateField label={t("leaverPeek.completedOn")} status={missingStatus("day")} value={completedOn} onChange={setCompletedOn} isDisabled={confirm.isPending} />
            <TextInput
              label={step.evidenceRequired ? t("leaverPeek.reference") : t("leaverPeek.referenceOptional")}
              status={missingStatus("reference")}
              labelTooltip={t("newHires.referenceHint")}
              placeholder={t("leaverPeek.forExampleIT1042")}
              value={reference}
              onChange={setReference}
              isDisabled={confirm.isPending}
            />
            {limits && (
              <FileInput
                label={t("leaverPeek.proof")}
                isOptional
                labelTooltip={t("newHires.proofHint", { size: formatBytes(limits.maxBytes) })}
                value={file}
                onChange={(next) => proofFile.setFile(Array.isArray(next) ? next[0] ?? null : next)}
                accept={acceptedFiles(limits)}
                status={missingStatus("file") ?? (fileProblem ? { type: "error", message: fileProblem } : undefined)}
                isDisabled={confirm.isPending}
              />
            )}
          </FormDrawer>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.step : null}>
        {(step) => (
          <ConfirmDialog
            title={t("leaverPeek.withdrawQuestion")}
            description={t("newHires.withdrawHint", { name: stepName(step) })}
            actionLabel={t("leaverPeek.withdrawConfirmation")}
            actionVariant="destructive"
            isBusy={withdraw.isPending}
            error={error || undefined}
            onClose={close}
            onConfirm={() => record && step.confirmation
              && withdraw.mutate({ id: record.id, confirmationId: step.confirmation.id })}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "dismiss" ? true : null}>
        <ReasonDialog
          title={t("newHires.dismissQuestion", { name: record?.person.displayName ?? "" })}
          consequence={t("newHires.dismissHint")}
          reasonLabel={t("newHires.dismissReason")}
          reasonPlaceholder={t("newHires.dismissReasonExample")}
          reasonValue={reason}
          onReasonChange={(next) => setReason(next.slice(0, DISMISS_REASON_MAX))}
          actionLabel={t("newHires.notANewHire")}
          actionVariant="primary"
          isSubmitting={dismiss.isPending}
          onMissing={showMissing}
          reasonError={missingStatus("reason")?.message}
          error={error || undefined}
          onClose={close}
          onSubmit={() => record && dismiss.mutate(record.id)}
        />
      </OverlayPresence>
    </>
  );
}
