import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { views } from "../workspace-nav";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { AssignedPolicy } from "./transport";
import { useAssignedPolicies } from "./useAssignedPolicies";
import { useRecordTitle } from "../ui/documentTitle";

function AssignmentDetail({ detail, model }: { detail: AssignedPolicy; model: ReturnType<typeof useAssignedPolicies> }) {
  const [confirming, setConfirming] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const confirmHeading = useRef<HTMLHeadingElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const { assignment, policy } = detail;
  useRecordTitle(policy.title);
  useLayoutEffect(() => { heading.current?.focus(); }, [policy.revisionDigest]);
  useLayoutEffect(() => { if (confirming) confirmHeading.current?.focus(); }, [confirming]);
  useLayoutEffect(() => { if (assignment.acknowledgedAt) heading.current?.focus(); }, [assignment.acknowledgedAt]);

  return (
    <VStack as="section" aria-labelledby="assigned-revision-heading" gap={4}>
      <VStack gap={2}>
        <Heading id="assigned-revision-heading" level={2} ref={heading} tabIndex={-1}>Assigned policy revision</Heading>
        <Heading level={3}>{policy.title}</Heading>
        <Text type="supporting">Revision {policy.revision} · Published <CheckTimestamp value={policy.publishedAt} /></Text>
        {assignment.acknowledgedAt && (
          <Text type="supporting">Acknowledged on <CheckTimestamp value={assignment.acknowledgedAt} /></Text>
        )}
      </VStack>
      <Text as="p" dir="auto" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{policy.content}</Text>
      {model.error && <Banner role="alert" status="error" title={model.error} />}
      {assignment.acknowledgedAt === null && (confirming ? (
        <VStack as="section" aria-labelledby="confirm-policy-acknowledgement" gap={2}>
          <Heading level={3} id="confirm-policy-acknowledgement" tabIndex={-1} ref={confirmHeading}>Confirm acknowledgement</Heading>
          <Text as="p" type="supporting">Record that you read revision {policy.revision}.</Text>
          <HStack gap={2} wrap="wrap">
            <Button label="Confirm acknowledgement" variant="primary" isLoading={model.saving} onClick={model.acknowledge} />
            <Button label="Cancel" variant="ghost" isDisabled={model.saving} onClick={() => {
              setConfirming(false);
              window.requestAnimationFrame(() => trigger.current?.focus());
            }} />
          </HStack>
        </VStack>
      ) : (
        <VStack hAlign="start">
          <Button label="Acknowledge revision" ref={trigger} variant="primary" onClick={() => setConfirming(true)} />
        </VStack>
      ))}
    </VStack>
  );
}

export default function AssignedPolicies({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const model = useAssignedPolicies(access, onAccessChange);
  const { screen } = model;
  const rowButtons = useRef(new Map<string, HTMLButtonElement>());
  const restoreRow = useRef<string | undefined>(undefined);
  const focusedRow = useRef<string | undefined>(undefined);
  const listHeading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    if (screen.kind !== "list") return;
    const row = restoreRow.current ?? (document.activeElement === document.body ? focusedRow.current : undefined);
    restoreRow.current = undefined;
    if (!row) return;
    focusedRow.current = undefined;
    (rowButtons.current.get(row) ?? listHeading.current)?.focus();
  }, [screen]);

  if (screen.kind === "loading") return <Spinner label="Loading assigned policies" />;
  if (screen.kind === "error" || screen.kind === "unavailable") {
    return <Banner role="alert" status="error" title={screen.kind === "error" ? "Could not load assigned policies." : "Assigned policies are unavailable."}
      endContent={<Button label="Retry" onClick={model.retry} />} />;
  }
  if (screen.kind === "list") {
    return (
      <VStack gap={3}>
        <Heading id="assigned-policies-list" level={2} ref={listHeading} tabIndex={-1}>Assigned policy revisions</Heading>
        {screen.page.items.length ? (
          <List density="compact" hasDividers aria-labelledby="assigned-policies-list">
            {screen.page.items.map((item) => (
              <ListItem key={item.id} label={(
                <Button label={item.title} variant="ghost"
                  style={{ textAlign: "start", whiteSpace: "normal", maxWidth: "100%", height: "auto", minHeight: "var(--spacing-11)" }}
                  ref={(element) => { if (element) rowButtons.current.set(item.id, element); else rowButtons.current.delete(item.id); }}
                  onFocus={() => { focusedRow.current = item.id; }}
                  onBlur={(event) => {
                    if (event.relatedTarget && event.relatedTarget !== document.body && focusedRow.current === item.id) focusedRow.current = undefined;
                  }}
                  onClick={() => { restoreRow.current = item.id; model.select(item); }}>
                  <Text type="label" weight="semibold" style={{ overflowWrap: "anywhere" }}>{item.title}</Text>
                </Button>
              )} description={<Text type="supporting">Revision {item.revision} · {item.acknowledgedAt ? "Acknowledged" : "Pending"}</Text>} />
            ))}
          </List>
        ) : (
          <EmptyState title="No assigned policies" headingLevel={2}
            description="Your compliance team assigns policies to you here for acknowledgement. Requests for evidence wait in My work."
            actions={<Link href={views["my-work"].href} hasUnderline>Open My work</Link>} />
        )}
        {model.paging === "error" && <Banner status="error" role="alert" title="Could not load older assignments." />}
        {screen.page.nextBefore !== null && (
          <VStack hAlign="start">
            <Button label={model.paging === "error" ? "Retry" : "Load older assignments"}
              variant="secondary" isLoading={model.paging === "loading"} onClick={model.loadOlder} />
          </VStack>
        )}
      </VStack>
    );
  }

  return (
    <VStack gap={4}>
      <VStack hAlign="start">
        <Button label="Back to assigned policies" variant="ghost" onClick={model.back} />
      </VStack>
      {screen.kind === "opening" && <Spinner label="Loading assigned policy revision" />}
      {screen.kind === "reading-error" && <Banner role="alert" status="error" title="Could not load the assigned revision."
        endContent={<Button label="Retry" onClick={model.retryDetail} />} />}
      {screen.kind === "detail" && <AssignmentDetail key={screen.detail.assignment.id} detail={screen.detail} model={model} />}
    </VStack>
  );
}
