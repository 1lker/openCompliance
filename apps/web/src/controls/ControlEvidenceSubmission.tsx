import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { listCustodyEvidence, type EvidenceChoice, type EvidenceRequest } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import ManualEvidenceForm from "./ManualEvidenceForm";
import type { ManualEvidence } from "./manualEvidenceTransport";

type SubmissionProps = {
  access: WorkspaceAccess;
  request: EvidenceRequest;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (choice: EvidenceChoice) => void;
  onScopeError: (failure: unknown) => void;
};

function ExistingEvidence({ access, request, busy, error, onConfirm, onScopeError }: Omit<SubmissionProps, "onCancel">) {
  const [selected, setSelected] = useState<ManualEvidence>();
  const heading = useRef<HTMLHeadingElement>(null);
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listCustodyEvidence(access, request.controlId, before, signal), [access, request.controlId]);
  const catalogue = useScopeRecords(read, onScopeError);
  const choices = catalogue.page?.items.filter((evidence) => evidence.controlRevision === request.controlRevision) ?? [];
  const cursor = catalogue.page?.nextBefore ?? null;
  useLayoutEffect(() => { heading.current?.focus(); }, [selected]);

  return (
    <VStack gap={3}>
      <Heading level={5} ref={heading} tabIndex={-1}>{selected ? "Confirm existing evidence" : "Choose existing evidence"}</Heading>
      {selected ? (
        <VStack gap={2}>
          <Text as="p" weight="semibold">{selected.title}</Text>
          <ManualEvidenceDetails evidence={selected} />
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap">
            <Button label="Confirm evidence submission" variant="primary" isLoading={busy}
              onClick={() => onConfirm({ kind: "existing", evidence: selected })} />
            <Button label="Choose different evidence" variant="ghost" isDisabled={busy} onClick={() => setSelected(undefined)} />
          </HStack>
        </VStack>
      ) : (
        <>
          {choices.length ? (
            <List aria-label="Existing evidence for this revision" hasDividers density="compact">
              {choices.map((item) => (
                <ListItem key={item.id} label={item.title} description={(
                  <VStack gap={2} hAlign="start">
                    <Text type="supporting"><DateText value={item.evidenceOn} /> · <Code>{item.documentReference}</Code></Text>
                    <Button label={`Choose evidence ${item.id}`} variant="secondary" onClick={() => setSelected(item)} />
                  </VStack>
                )} />
              ))}
            </List>
          ) : catalogue.page && <Text as="p" color="secondary">No evidence for this revision in the loaded records.</Text>}
          <ScopePageActions label="existing evidence" status={catalogue.status} hasOlder={cursor !== null}
            load={() => void catalogue.load(cursor)} />
        </>
      )}
    </VStack>
  );
}

export default function ControlEvidenceSubmission(props: SubmissionProps) {
  const { request, busy, error, onCancel, onConfirm } = props;
  const [method, setMethod] = useState<"existing" | "record">();
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { if (!method) heading.current?.focus(); }, [method]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={4} ref={heading} id={headingId} tabIndex={-1}>Submit evidence</Heading>
      {method === "existing" && <ExistingEvidence {...props} />}
      {method === "record" && (
        <ManualEvidenceForm heading="Record evidence for this request" submitLabel="Submit new evidence"
          busy={busy} error={error} onRecord={(metadata) => onConfirm({ kind: "record", ...metadata })}
          onCancel={() => setMethod(undefined)} />
      )}
      {!method && (
        <VStack gap={3}>
          <Text as="p" type="supporting">{request.controlTitle} · Revision {request.controlRevision}</Text>
          <HStack gap={2} wrap="wrap">
            <Button label="Use existing evidence" onClick={() => setMethod("existing")} />
            <Button label="Record and submit evidence" onClick={() => setMethod("record")} />
            <Button label="Cancel" variant="ghost" onClick={onCancel} />
          </HStack>
        </VStack>
      )}
      {method === "existing" && (
        <VStack hAlign="start">
          <Button label="Back to submission options" variant="ghost" isDisabled={busy} onClick={() => setMethod(undefined)} />
        </VStack>
      )}
    </VStack>
  );
}
