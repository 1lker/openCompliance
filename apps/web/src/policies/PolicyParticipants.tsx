import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { requestControlResponse } from "../controls/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { withRequestTimeout } from "../shared/timeouts";
import { FactAction, InlineRow, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { LifecycleText } from "../ui/status/LifecycleText";
import { SignatureActions } from "./DocumentSigning";
import type { PolicyRevision } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

type Duty = "approver" | "signatory";
const memberRoles = ["operator", "participant", "reviewer", "tester"] as const;

export function ParticipantField({ duty, access, revision, editable, onRefresh, onAuthFailure }: {
  duty: Duty;
  access: WorkspaceAccess;
  revision: PolicyRevision;
  editable: boolean;
  onRefresh: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState("");
  const participants = revision.participants?.filter((p) => p.duty === duty) ?? [];
  const approval = duty === "approver";
  const change = useMutation({
    mutationFn: ({ member, add }: { member: string; add: boolean }) => requestControlResponse(
      `/api/program/policies/${revision.policyId}/revisions/${revision.revision}/participants`, access, {
        method: "POST", signal: withRequestTimeout(), headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, duty, target: member, add }),
      },
    ),
    onSuccess: () => {
      setOpen(false);
      onRefresh();
    },
  });
  const manage = approval ? t("policies.manageApprovers") : t("policies.manageSignatories");
  function edit() {
    setTarget("");
    change.reset();
    setOpen(true);
  }
  const people = participants.map(({ person, decision, requestId, signedAt }) => (
        <TightStack key={person.id}>
          <MemberPerson person={person} secondary={decision
            ? <LifecycleText kind="policy" state={decision} size="supporting" />
            : signedAt ? t("policies.signed") : requestId ? t("policies.awaitingSignature") : approval && revision.state === "in_review" ? t("policies.awaitingApproval") : undefined} />
          {requestId && (signedAt || (person.id === access.memberId && revision.state === "approved")) && (
            <SignatureActions access={access} id={requestId} signed={Boolean(signedAt)} onRefresh={onRefresh} />
          )}
        </TightStack>
      ));
  const { showMissing, missingStatus } = useMissingInput(target ? null : ["member", t("policies.chooseMember")], open);
  return (
    <TightStack>
      {editable && participants.length > 0 ? (
        <InlineRow justify="between" wrap="nowrap">
          <TightStack>{people}</TightStack>
          <IconButton variant="ghost" icon={<Icon icon="oc:add" />} tooltip={manage} label={manage} onClick={edit} />
        </InlineRow>
      ) : people}
      {!editable && !participants.length && <Text color="secondary">{t("policies.noneAssigned")}</Text>}
      {editable && (
        <>
          {!participants.length && (
            <FactAction variant="ghost" icon={<Icon icon="oc:add" />} label={t(approval ? "policies.addApprover" : "policies.addSignatory")} onClick={edit} />
          )}
          <FormDialog isOpen={open} title={manage} onClose={() => setOpen(false)}
            submitLabel={t(approval ? "policies.addApprover" : "policies.addSignatory")} isSubmitting={change.isPending} onMissing={showMissing}
            error={change.isError ? t("policies.updateDraftFailed") : undefined}
            onSubmit={() => change.mutate({ member: target, add: true })}>
            {participants.map(({ person }) => (
              <InlineRow key={person.id} justify="between">
                <MemberPerson person={person} />
                <Button variant="ghost" label={t("policies.remove")} isDisabled={change.isPending}
                  onClick={() => change.mutate({ member: person.id, add: false })} />
              </InlineRow>
            ))}
            <PersonPicker access={access} label={t("policies.workspaceMember")} status={missingStatus("member")} value={target} onChange={setTarget}
              onAuthFailure={onAuthFailure} isDisabled={change.isPending}
              {...(approval ? { role: "operator" as const, capability: "approval" as const } : { roles: memberRoles })}
              disabledMemberReason={(id) => participants.some((p) => p.person.id === id) ? t("policies.alreadyAssigned") : undefined}
              labelTooltip={approval ? t("policies.approverHint") : t("policies.signatoryHint")} />
          </FormDialog>
        </>
      )}
    </TightStack>
  );
}
