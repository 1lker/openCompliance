import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { MemberPerson } from "../people/useMemberPeople";
import type { PolicyRevision } from "../policies/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { apiErrorCode, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, InlineRow, Rows, TightStack } from "../ui/layout";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { CheckTimestamp } from "../WorkspaceOverview";
import { assignAcknowledgement, listPolicyAssignments } from "./transport";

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
    if (request.current?.recipient !== participant) request.current = { recipient: participant, nonce: createRequestId() };
    try {
      const saved = await assignAcknowledgement(access, revision, participant, request.current.nonce, withRequestTimeout(signal));
      if (signal.aborted) return;
      request.current = undefined;
      records.remember(saved);
      toast.done(saved.active ? "Acknowledgement assigned." : "The previous assignment is revoked.");
      setForm(false);
    } catch (failure) {
      if (signal.aborted) return;
      const code = apiErrorCode(failure);
      if (code === "policy_acknowledgement_already_assigned") {
        setForm(false);
        toast.failed("An active assignment already exists for this participant.");
        void records.load();
      } else if (isNotFoundError(failure)) {
        try {
          await listPolicyAssignments(access, revision, null, withRequestTimeout(signal));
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
    <ContentStack id={headingId} as="section" aria-labelledby={`${headingId}-heading`}>
      <InlineRow justify="between">
        <Heading level={4} id={`${headingId}-heading`}>Policy acknowledgements</Heading>
        {!form && <Button label="Assign acknowledgement" variant="secondary" ref={assignButton} isDisabled={!records.page || records.status === "loading"}
          onClick={() => { setParticipant(""); setReturned(new Set()); setError(""); toast.clearFailures(); setForm(true); }} />}
      </InlineRow>
      {form && (
        <form noValidate onSubmit={(event) => void submit(event)}>
          <ContentStack>
            <Heading level={5} ref={formHeading} tabIndex={-1}>Assign acknowledgement</Heading>
            <Text as="p" type="supporting" color="secondary">{revision.title} · Published revision {revision.revision}</Text>
            <PersonPicker access={access} role="participant" label="Participant" value={participant} onChange={setParticipant}
              onReturnedIdsChange={setReturned} onAuthFailure={(failure) => void records.rejectScope(failure ?? new ControlScopeError())}
              isDisabled={busy} isRequired />
            {error && <Banner status="error" role="alert" title={error} />}
            <Actions>
              <Button label="Send assignment" type="submit" variant="primary" isLoading={busy} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={() => setForm(false)} />
            </Actions>
          </ContentStack>
        </form>
      )}
      {records.page?.items.length ? (
        <Rows kind="log" aria-label="Acknowledgement assignments">
          {records.page.items.map((item) => (
            <ListItem key={item.id} label={<MemberPerson person={item.recipient} />} description={(
              <TightStack>
                <Text type="supporting" color="secondary">{item.active ? "Active" : "Revoked"} · {item.acknowledgedAt ? "Acknowledged" : "Pending"}</Text>
                <Text type="supporting" color="secondary">Assigned <CheckTimestamp value={item.assignedAt} /></Text>
                {item.acknowledgedAt && <Text type="supporting" color="secondary">Acknowledged <CheckTimestamp value={item.acknowledgedAt} /></Text>}
              </TightStack>
            )} />
          ))}
        </Rows>
      ) : records.page && <Text as="p" color="secondary">No acknowledgements assigned for this revision.</Text>}
      <ScopePageActions label="acknowledgement assignments" status={records.status} hasOlder={cursor !== null}
        disabled={busy || form} load={() => void records.load(cursor)} />
    </ContentStack>
  );
}

export default function PolicyAcknowledgements(props: Props) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  if (!props.revision.publication) return null;
  return (
    <ContentStack>
      <Actions>
        <Button label={open ? "Hide acknowledgements" : "View acknowledgements"} variant="secondary" aria-expanded={open}
          aria-controls={open ? panelId : undefined} onClick={() => setOpen((visible) => !visible)} />
      </Actions>
      {open && <ContentStack id={panelId}><Assignments {...props} /></ContentStack>}
    </ContentStack>
  );
}
