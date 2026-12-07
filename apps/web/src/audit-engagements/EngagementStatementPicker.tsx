import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listStatements, type Statement } from "../applicability-statements/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { Actions, ContentStack, InlineRow, Rows, TightStack } from "../ui/layout";

type PickerProps = {
  access: WorkspaceAccess;
  disabled: boolean;
  atLimit: boolean;
  onAuthFailure: (failure?: ApiError) => void;
  onPin: (statement: Statement) => void;
};

function StatementSummary({ statement }: { statement: Statement }) {
  return (
    <TightStack>
      <Text type="supporting" color="secondary">Statement {statement.id} · {statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
      <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
    </TightStack>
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
    <ContentStack id="audit-statement-choices">
      {statements.page?.items.length ? (
        <Rows kind="log" aria-label="Saved statements">
          {statements.page.items.map((statement) => (
            <ListItem key={statement.id} label={<Text weight="semibold">{statement.title}</Text>} description={(
              <ContentStack>
                <StatementSummary statement={statement} />
                <Actions stretchBelow="narrow">
                  <Button type="button" label={`Review ${statement.title} (statement ${statement.id})`} variant="secondary"
                    aria-current={review?.id === statement.id ? "true" : undefined} isDisabled={disabled || atLimit}
                    onClick={() => setReviewId(statement.id)} />
                </Actions>
              </ContentStack>
            )} />
          ))}
        </Rows>
      ) : statements.page && <Text as="p" color="secondary">No saved applicability statements.</Text>}
      <ScopePageActions label="statements" status={statements.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void statements.load(cursor)} />
      {review && (
        <>
          <Divider />
          <ContentStack as="section" aria-labelledby="confirm-audit-statement-heading">
            <Heading id="confirm-audit-statement-heading" level={3} accessibilityLevel={3}>Confirm applicability statement</Heading>
            <Text as="p" weight="semibold">{review.title}</Text>
            <StatementSummary statement={review} />
            <Actions stretchBelow="narrow">
              <Button type="button" label="Pin statement" variant="secondary" isDisabled={disabled || atLimit}
                onClick={() => onPin(review)} />
            </Actions>
          </ContentStack>
        </>
      )}
    </ContentStack>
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
  const heading = (
    <Heading id="engagement-statement-heading" level={3} accessibilityLevel={2}>Applicability statement</Heading>
  );
  const action = (
    <Actions stretchBelow="narrow">
      {pinned ? (
        <Button ref={removeButton} type="button" label="Remove statement" variant="ghost" isDisabled={props.disabled}
          onClick={onRemove} />
      ) : (
        <Button ref={chooseButton} type="button" label={open ? "Hide saved statements" : "Choose statement"} variant="secondary"
          aria-controls={open ? "audit-statement-choices" : undefined} aria-expanded={open}
          isDisabled={props.disabled || (!open && props.atLimit)}
          onClick={() => setOpen((visible) => !visible)} />
      )}
    </Actions>
  );
  return (
    <ContentStack as="section" aria-labelledby="engagement-statement-heading">
      <InlineRow justify="between">
        {heading}
        {action}
      </InlineRow>
      {pinned ? (
        <>
          <Text as="p" weight="semibold">{pinned.title}</Text>
          <StatementSummary statement={pinned} />
        </>
      ) : open && (
        <StatementChoices {...props} onPin={(statement) => { props.onPin(statement); setOpen(false); }} />
      )}
    </ContentStack>
  );
}
