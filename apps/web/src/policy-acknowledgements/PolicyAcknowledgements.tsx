import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { PolicyRevision } from "../policies/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import { assignAcknowledgement, listPolicyAssignments } from "./transport";
import { MemberPerson } from "../people/useMemberPeople";
import { useActionToast } from "../ui/feedback";

type Props = { access: WorkspaceAccess; revision: PolicyRevision; onScopeError: (failure: unknown) => void };

function Assignments({ access, revision, onScopeError }: Props) {
  const [form, setForm] = useState(false);
  const [participant, setParticipant] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const pending = useRef(false);
  const request = useRef<{ recipient: string; nonce: string } | undefined>(undefined);
  const headingId = useId();
  const formHeading = useRef<HTMLHeadingElement>(null);
  const assignButton = useRef<HTMLButtonElement>(null);
  const wasOpen = useRef(false);
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyAssignments(access, revision, before, signal), [access, revision]);
  const records = useScopeRecords(read, onScopeError);
  const cursor = records.page?.nextBefore ?? null;
  useLayoutEffect(() => {
    if (form) formHeading.current?.focus();
    else if (wasOpen.current) assignButton.current?.focus();
    wasOpen.current = form;
  }, [form]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || pending.current || !form) return;
    if (!returned.has(participant)) {
      setError("Select an active participant.");
      return;
    }
    pending.current = true;
    setBusy(true);
    setError("");
    if (request.current?.recipient !== participant) request.current = { recipient: participant, nonce: crypto.randomUUID() };
    try {
      const saved = await assignAcknowledgement(access, revision, participant, request.current.nonce, bounded(signal));
      if (signal.aborted) return;
      request.current = undefined;
      records.remember(saved);
      toast.done(saved.active ? "Acknowledgement assigned." : "The previous assignment is revoked.");
      setForm(false);
    } catch (failure) {
      if (signal.aborted) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_acknowledgement_already_assigned") {
        setForm(false);
        toast.failed("An active assignment already exists for this participant.");
        void records.load();
      } else if (failure instanceof ApiError && failure.status === 404) {
        try {
          await listPolicyAssignments(access, revision, null, bounded(signal));
          if (!signal.aborted) setError("The selected participant is unavailable.");
        } catch (readFailure) {
          if (!signal.aborted && !records.rejectScope(readFailure)) setError("Could not verify this assignment. Try again.");
        }
      } else if (records.rejectScope(failure)) {
        return;
      } else if (code === "request_id_reused") {
        request.current = undefined;
        setError("This request conflicts with a previous assignment. Review the participant before retrying.");
      } else setError("Could not assign the acknowledgement. Try again.");
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <VStack id={headingId} as="section" aria-labelledby={`${headingId}-heading`} gap={3}>
      <HStack gap={2} vAlign="center" justify="between" wrap="wrap">
        <Heading level={4} id={`${headingId}-heading`}>Policy acknowledgements</Heading>
        {!form && <Button label="Assign acknowledgement" variant="secondary" ref={assignButton} isDisabled={!records.page || records.status === "loading"}
          onClick={() => { setParticipant(""); setReturned(new Set()); setError(""); toast.clearFailures(); setForm(true); }} />}
      </HStack>
      {form && (
        <form noValidate onSubmit={(event) => void submit(event)}>
          <VStack gap={3}>
            <Heading level={5} ref={formHeading} tabIndex={-1}>Assign acknowledgement</Heading>
            <Text as="p" type="supporting">{revision.title} · Published revision {revision.revision}</Text>
            <AssignmentMemberSelector access={access} role="participant" label="Participant" value={participant} onChange={setParticipant}
              onReturnedIdsChange={setReturned} onAuthFailure={(failure) => void records.rejectScope(failure ?? new ControlScopeError())}
              isDisabled={busy} isRequired />
            {error && <Banner status="error" role="alert" title={error} />}
            <HStack gap={2} wrap="wrap">
              <Button label="Send assignment" type="submit" variant="primary" isLoading={busy} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={() => setForm(false)} />
            </HStack>
          </VStack>
        </form>
      )}
      {records.page?.items.length ? (
        <List aria-label="Acknowledgement assignments" density="compact" hasDividers>
          {records.page.items.map((item) => (
            <ListItem key={item.id} label={<MemberPerson person={item.recipient} memberId={item.recipientMemberId} />} description={(
              <VStack gap={1}>
                <Text type="supporting">{item.active ? "Active" : "Revoked"} · {item.acknowledgedAt ? "Acknowledged" : "Pending"}</Text>
                <Text type="supporting">Assigned <CheckTimestamp value={item.assignedAt} /></Text>
                {item.acknowledgedAt && <Text type="supporting">Acknowledged <CheckTimestamp value={item.acknowledgedAt} /></Text>}
              </VStack>
            )} />
          ))}
        </List>
      ) : records.page && <Text as="p" color="secondary">No acknowledgements assigned for this revision.</Text>}
      <ScopePageActions label="acknowledgement assignments" status={records.status} hasOlder={cursor !== null}
        disabled={busy || form} load={() => void records.load(cursor)} />
    </VStack>
  );
}

export default function PolicyAcknowledgements(props: Props) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  if (!props.revision.publication) return null;
  return (
    <VStack gap={3}>
      <VStack hAlign="start">
        <Button label={open ? "Hide acknowledgements" : "View acknowledgements"} variant="secondary" aria-expanded={open}
          aria-controls={open ? panelId : undefined} onClick={() => setOpen((visible) => !visible)} />
      </VStack>
      {open && <VStack id={panelId}><Assignments {...props} /></VStack>}
    </VStack>
  );
}
