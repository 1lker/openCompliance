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
import { InlineRow, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { LifecycleText } from "../ui/status/LifecycleText";
import { SignatureActions } from "./DocumentSigning";
import type { PolicyRevision } from "./transport";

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
  const manage = approval ? "Manage approvers" : "Manage signatories";
  function edit() {
    setTarget("");
    change.reset();
    setOpen(true);
  }
  const people = participants.map(({ person, decision, requestId, signedAt }) => (
        <TightStack key={person.id}>
          <MemberPerson person={person} secondary={decision
            ? <LifecycleText kind="policy" state={decision} size="supporting" />
            : signedAt ? "Signed" : requestId ? "Awaiting signature" : approval && revision.state === "in_review" ? "Awaiting approval" : undefined} />
          {requestId && (signedAt || (person.id === access.memberId && revision.state === "approved")) && (
            <SignatureActions access={access} id={requestId} signed={Boolean(signedAt)} onRefresh={onRefresh} />
          )}
        </TightStack>
      ));
  return (
    <TightStack>
      {editable && participants.length > 0 ? (
        <InlineRow justify="between" wrap="nowrap">
          <TightStack>{people}</TightStack>
          <IconButton variant="ghost" icon={<Icon icon="oc:add" />} tooltip={manage} label={manage} onClick={edit} />
        </InlineRow>
      ) : people}
      {!editable && !participants.length && <Text color="secondary">None assigned</Text>}
      {editable && (
        <>
          {!participants.length && (
            <Button variant="ghost" icon={<Icon icon="oc:add" />} label={`Add ${duty}`} onClick={edit} />
          )}
          <FormDialog isOpen={open} title={manage} onClose={() => setOpen(false)}
            submitLabel={`Add ${duty}`} isSubmitting={change.isPending} isSubmitDisabled={!target}
            error={change.isError ? "Could not update this draft. Refresh and try again." : undefined}
            onSubmit={() => change.mutate({ member: target, add: true })}>
            {participants.map(({ person }) => (
              <InlineRow key={person.id} justify="between">
                <MemberPerson person={person} />
                <Button variant="ghost" label="Remove" isDisabled={change.isPending}
                  onClick={() => change.mutate({ member: person.id, add: false })} />
              </InlineRow>
            ))}
            <PersonPicker access={access} label="Workspace member" value={target} onChange={setTarget}
              onAuthFailure={onAuthFailure} isDisabled={change.isPending}
              {...(approval ? { role: "operator" as const, capability: "approval" as const } : { roles: memberRoles })}
              disabledMemberReason={(id) => participants.some((p) => p.person.id === id) ? "Already assigned" : undefined}
              description={approval ? "Everyone listed must approve this revision." : "Each person must sign the approved revision before publication."} />
          </FormDialog>
        </>
      )}
    </TightStack>
  );
}
