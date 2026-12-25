import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkQueuesListing } from "../my-work/queries";
import type { WorkKind } from "../my-work/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { PersonRecord } from "../ui/Person";
import { findingScopeError, findingTitleError, resolveRequestId, type RequestCache } from "./helpers";
import { updateExternalFinding, type Finding, type FindingDetails, type UpdateFinding } from "./transport";
import { findingRemediationKeys } from "./useFindingRemediation";

export interface EditFindingDrawerProps {
  access: WorkspaceAccess;
  finding: FindingDetails;
  onClose: () => void;
  /** The finding as saved, to show in place. */
  onSaved: (finding: Finding) => void;
  /** The finding changed on the server meanwhile: read it again. */
  onStale: () => void;
  onAccessChange: (error?: ApiError) => void;
}

function failureText(failure: unknown): string {
  if (failure instanceof ApiError) {
    if (failure.status === 409 && failure.reason === "original_report_already_recorded") {
      return auditText("theOriginalReportWasRecordedMeanwhileSoThe");
    }
    if (failure.status === 409 && failure.reason === "request_id_reused") {
      return auditText("thisEditWasAlreadySavedWithOtherValues");
    }
    if (failure.status === 404) {
      return auditText("theFindingOrTheTesterOrRemediationOwner");
    }
    if (failure.status === 400) return auditText("checkTheTitleScopeTesterAndRemediationOwner");
  }
  return auditText("couldNotSaveTheFindingTryAgain");
}

/** The work a finding is listed as in My work: its own steps, and its remediation task, named by the finding's title. */
const FINDING_WORK: readonly WorkKind[] = ["finding", "remediation_task"];

function knownPeople(...people: Array<PersonRecord | null | undefined>): PersonRecord[] {
  return people.filter((person): person is PersonRecord => person != null);
}

/**
 * Operator FormDrawer to edit a finding (IAN-839). Title and scope change until the original report is recorded,
 * because that report was written against them; the tester and the remediation owner change at any time. A recorded
 * report never changes. Only the fields that differ from the finding are sent.
 */
export function EditFindingDrawer({ access, finding, onClose, onSaved, onStale, onAccessChange }: EditFindingDrawerProps) {
  const { t } = useTranslation("audit-review");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const locked = finding.latestOutcome != null || finding.reports.length > 0;
  const [title, setTitle] = useState(finding.title);
  const [scope, setScope] = useState(finding.scope);
  const [testerId, setTesterId] = useState(finding.testerMemberId);
  const [ownerId, setOwnerId] = useState(finding.remediationOwnerMemberId);
  const [submitted, setSubmitted] = useState(false);
  const requestRef = useRef<RequestCache | null>(null);

  const normalizedTitle = title.trim();
  const normalizedScope = scope.trim();
  const titleError = locked ? undefined : normalizedTitle === "" ? t("enterATitle") : findingTitleError(normalizedTitle);
  const scopeError = locked ? undefined : normalizedScope === "" ? t("enterTheScope") : findingScopeError(normalizedScope);
  const changes: Omit<UpdateFinding, "workspaceId" | "memberId" | "requestId"> = {
    ...(!locked && normalizedTitle !== finding.title ? { title: normalizedTitle } : {}),
    ...(!locked && normalizedScope !== finding.scope ? { scope: normalizedScope } : {}),
    ...(testerId !== finding.testerMemberId ? { testerMemberId: testerId } : {}),
    ...(ownerId !== finding.remediationOwnerMemberId ? { remediationOwnerMemberId: ownerId } : {}),
  };
  const unchanged = Object.keys(changes).length === 0;
  const isDirty = title !== finding.title || scope !== finding.scope
    || testerId !== finding.testerMemberId || ownerId !== finding.remediationOwnerMemberId;

  const save = useMutation({
    mutationFn: (body: UpdateFinding) => updateExternalFinding(finding.id, body, withRequestTimeout()),
    onSuccess: (saved) => {
      // The server moves the open remediation task with its owner and names it by the finding's title.
      void queryClient.invalidateQueries({ queryKey: findingRemediationKeys.tasks(access, finding.id), exact: true });
      void queryClient.invalidateQueries(myWorkQueuesListing(access, FINDING_WORK));
      onSaved(saved);
      toast.done(t("findingSaved"));
      onClose();
    },
    onError: (failure) => {
      if (failure instanceof ApiError && failure.reason === "request_id_reused") requestRef.current = null;
      if (failure instanceof ApiError && (failure.status === 404 || failure.reason === "original_report_already_recorded")) {
        onStale();
      }
    },
  });
  const failure = save.error && !isAuthError(save.error) ? failureText(save.error) : undefined;

  function submit() {
    if (save.isPending || unchanged) return;
    setSubmitted(true);
    if (titleError || scopeError || !testerId || !ownerId) return;
    const base = { workspaceId: access.workspaceId, memberId: access.memberId, ...changes };
    save.mutate({ ...base, requestId: resolveRequestId(requestRef, JSON.stringify({ id: finding.id, ...base })) });
  }

  const busy = save.isPending;
  return (
    <FormDrawer
      title={t("editFinding")}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("saveFinding")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={unchanged ? t("changeAFieldToSave") : undefined}
      error={failure}
    >
      <FormSection title={t("basics")}>
        <TextInput
          label={t("title")}
          value={title}
          onChange={setTitle}
          isDisabled={busy || locked}
          description={locked ? t("fixedOnceTheOriginalReportIsRecorded") : undefined}
          status={submitted && titleError ? { type: "error", message: titleError } : undefined}
        />
        <TextArea
          label={t("scope")}
          value={scope}
          onChange={setScope}
          isDisabled={busy || locked}
          rows={4}
          maxLength={TEXT_MAX}
          description={locked ? t("fixedOnceTheOriginalReportIsRecorded") : t("whatWasTestedAndWhere")}
          status={submitted && scopeError ? { type: "error", message: scopeError } : undefined}
        />
      </FormSection>
      <FormSection title={t("people")}>
        <FieldPair>
          <PersonPicker
            access={access}
            role="tester"
            label={t("tester")} status={submitted && !testerId ? { type: "error", message: t("chooseATester") } : undefined}
            value={testerId}
            onChange={setTesterId}
            onAuthFailure={(error) => onAccessChange(error?.status === 404 ? undefined : error)}
            isDisabled={busy}
            knownPeople={knownPeople(finding.tester)}
          />
          <PersonPicker
            access={access}
            role="operator"
            label={t("remediationOwner")} status={submitted && !ownerId ? { type: "error", message: t("chooseARemediationOwner") } : undefined}
            value={ownerId}
            onChange={setOwnerId}
            onAuthFailure={(error) => onAccessChange(error?.status === 404 ? undefined : error)}
            isDisabled={busy}
            knownPeople={knownPeople(finding.remediationOwner)}
          />
        </FieldPair>
        {ownerId !== finding.remediationOwnerMemberId && <Text color="secondary">{t("ownerSeesFinding")}</Text>}
      </FormSection>
    </FormDrawer>
  );
}
