import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listStatements, type Statement } from "../applicability-statements/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";

type PickerProps = {
  access: WorkspaceAccess;
  disabled: boolean;
  atLimit: boolean;
  onAuthFailure: (failure?: ApiError) => void;
  onPin: (statement: Statement) => void;
};

function StatementSummary({ statement }: { statement: Statement }) {
  return (
    <VStack gap={1}>
      <Text type="supporting">Statement <Code>{statement.id}</Code> · {statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
      <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
    </VStack>
  );
}

function StatementChoices({ access, disabled, atLimit, onAuthFailure, onPin }: PickerProps) {
  const [reviewId, setReviewId] = useState<string>();
  const read = useCallback((before: string | null, signal: AbortSignal) => listStatements(access, before, signal), [access]);
  const reject = useCallback((failure: unknown) =>
    onAuthFailure(failure instanceof ApiError && failure.status !== 404 ? failure : undefined), [onAuthFailure]);
  const statements = useScopeRecords(read, reject);
  const cursor = statements.page?.nextBefore ?? null;
  const review = statements.page?.items.find(({ id }) => id === reviewId);

  return (
    <VStack id="audit-statement-choices" gap={2}>
      {statements.page?.items.length ? (
        <List aria-label="Saved statements" density="compact" hasDividers>
          {statements.page.items.map((statement) => (
            <ListItem key={statement.id} label={<Text weight="semibold">{statement.title}</Text>} description={(
              <VStack gap={2} hAlign="start">
                <StatementSummary statement={statement} />
                <Button type="button" label={`Review ${statement.title} (statement ${statement.id})`} variant="secondary"
                  aria-current={review?.id === statement.id ? "true" : undefined} isDisabled={disabled || atLimit}
                  className="engagements-touch-action" onClick={() => setReviewId(statement.id)} />
              </VStack>
            )} />
          ))}
        </List>
      ) : statements.page && <Text as="p" color="secondary">No saved applicability statements.</Text>}
      <ScopePageActions label="statements" status={statements.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void statements.load(cursor)} />
      {review && (
        <VStack as="section" aria-labelledby="confirm-audit-statement-heading" gap={2} hAlign="start" className="engagements-card-surface">
          <Heading id="confirm-audit-statement-heading" level={4}>Confirm applicability statement</Heading>
          <Text as="p" weight="semibold">{review.title}</Text>
          <StatementSummary statement={review} />
          <Button type="button" label="Pin statement" isDisabled={disabled || atLimit}
            className="engagements-touch-action" onClick={() => onPin(review)} />
        </VStack>
      )}
    </VStack>
  );
}

export default function EngagementStatementPicker({
  pinned, onRemove, ...props
}: PickerProps & { pinned?: Statement; onRemove: () => void }) {
  const [open, setOpen] = useState(false);
  const chooseButton = useRef<HTMLButtonElement>(null);
  const removeButton = useRef<HTMLButtonElement>(null);
  const wasPinned = useRef(false);
  useLayoutEffect(() => {
    if (pinned && !wasPinned.current) removeButton.current?.focus();
    if (!pinned && wasPinned.current) chooseButton.current?.focus();
    wasPinned.current = Boolean(pinned);
  }, [pinned]);
  return (
    <VStack as="section" aria-labelledby="engagement-statement-heading" gap={2} hAlign="start">
      <Heading id="engagement-statement-heading" level={3}>Applicability statement</Heading>
      {pinned ? (
        <>
          <Text as="p" weight="semibold">{pinned.title}</Text>
          <StatementSummary statement={pinned} />
          <Button ref={removeButton} type="button" label="Remove statement" variant="ghost" isDisabled={props.disabled}
            className="engagements-touch-action" onClick={onRemove} />
        </>
      ) : (
        <>
          <Button ref={chooseButton} type="button" label={open ? "Hide saved statements" : "Choose statement"} variant="secondary"
            aria-controls={open ? "audit-statement-choices" : undefined} aria-expanded={open}
            isDisabled={props.disabled || (!open && props.atLimit)} className="engagements-touch-action"
            onClick={() => setOpen((visible) => !visible)} />
          {open && <StatementChoices {...props} onPin={(statement) => { props.onPin(statement); setOpen(false); }} />}
        </>
      )}
    </VStack>
  );
}
