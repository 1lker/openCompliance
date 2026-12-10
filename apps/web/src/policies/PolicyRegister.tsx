import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useId, useMemo, useState, type Ref } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  RegisterTable,
  TableRowButton,
  TightStack,
} from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { Policy } from "./transport";

type Props = {
  policies: Policy[];
  canOpen: boolean;
  canManage?: boolean;
  onOpen: (policy: Policy) => void;
  rowRef: (id: string) => Ref<HTMLButtonElement>;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
};

function OpenPolicy({ policy, disabled, onOpen, buttonRef }: {
  policy: Policy; disabled: boolean; onOpen: (policy: Policy) => void; buttonRef: Ref<HTMLButtonElement>;
}) {
  return (
    <TableRowButton
      label={policy.title}
      isDisabled={disabled}
      buttonRef={buttonRef}
      onClick={() => { if (!disabled) onOpen(policy); }}
    >
      <WrittenText as="span" type="label" weight="semibold" dir="auto">{policy.title}</WrittenText>
    </TableRowButton>
  );
}

/** The revision number shown beside the state when it is not already the one the In force column names. */
function stateRevision(policy: Policy): number | undefined {
  return policy.currentState === "in_force" && policy.inForceRevision === policy.currentRevision
    ? undefined
    : policy.currentRevision;
}

function inForceText(policy: Policy) {
  return policy.inForceRevision === null ? "Nothing in force" : `Revision ${policy.inForceRevision}`;
}

/** Which earlier revision is in force when the current revision is not the one in force. */
function priorInForceText(policy: Policy): string | null {
  if (policy.currentState === "in_force" || policy.inForceRevision === null) return null;
  return `Revision ${policy.inForceRevision} in force`;
}

/**
 * Stacked row below 640 px: keeps the title trigger, state and review date, and owner/in-force metadata
 * within three layers.
 */
function StackedPolicyRow({ policy, disabled, onOpen, buttonRef }: {
  policy: Policy; disabled: boolean; onOpen: (policy: Policy) => void; buttonRef: Ref<HTMLButtonElement>;
}) {
  const detailsId = useId();
  const priorInForce = priorInForceText(policy);
  const hasReviewDate = policy.inForceRevision !== null && policy.nextReviewOn !== null;
  const missingReviewDate = policy.inForceRevision !== null && policy.nextReviewOn === null;
  return (
    <TableRowButton
      label={policy.title}
      aria-label={policy.title}
      aria-describedby={detailsId}
      isDisabled={disabled}
      buttonRef={buttonRef}
      onClick={() => { if (!disabled) onOpen(policy); }}
    >
      <TightStack as="span">
        <WrittenText as="span" type="label" weight="semibold" dir="auto">{policy.title}</WrittenText>
        <TightStack as="span" id={detailsId}>
          <InlineRow as="span">
            <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
            {hasReviewDate && <PolicyNextReview policy={policy} prefix="Next review" />}
          </InlineRow>
          <InlineFacts
            items={[
              <bdi key="owner">{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi>,
              priorInForce,
              missingReviewDate ? "No review date" : false,
            ]}
          />
        </TightStack>
      </TightStack>
    </TableRowButton>
  );
}

export default function PolicyRegister({
  policies,
  canOpen,
  canManage = true,
  onOpen,
  rowRef,
  recentlySavedRowId,
  onRecentlySavedEnd,
}: Props) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLocaleLowerCase();
  const handleQueryChange = (next: string) => {
    if (next.trim().toLocaleLowerCase() !== needle) {
      onRecentlySavedEnd?.();
    }
    setQuery(next);
  };
  const visible = useMemo(
    () => (needle ? policies.filter(({ title }) => title.toLocaleLowerCase().includes(needle)) : policies),
    [policies, needle],
  );
  const open = (policy: Policy) => (
    <OpenPolicy policy={policy} disabled={!canOpen} onOpen={onOpen} buttonRef={rowRef(policy.id)} />
  );

  // Next review keeps a fixed 152 px so an overdue date (icon + unwrapped date inside balanced cell padding)
  // never clips from 640 px up; the other columns share what remains with minWidth 0 so all five fit without
  // sideways scroll.
  const wide: TableColumn<Policy>[] = [
    { key: "title", header: "Policy", width: proportional(2.8, { minWidth: 0 }), renderCell: open },
    {
      key: "state", header: "State", width: proportional(2.1, { minWidth: 0 }),
      renderCell: (policy) => <PolicyStatus state={policy.currentState} revision={stateRevision(policy)} />,
    },
    {
      key: "inForce", header: "In force", width: proportional(1.8, { minWidth: 0 }),
      renderCell: (policy) => (
        <Text as="span" color={policy.inForceRevision === null ? "secondary" : undefined}>{inForceText(policy)}</Text>
      ),
    },
    { key: "owner", header: "Owner", width: proportional(1.8, { minWidth: 0 }),
      renderCell: (policy) => <MemberPerson person={policy.owner} /> },
    { key: "nextReview", header: "Next review", width: pixel(152),
      renderCell: (policy) => <PolicyNextReview policy={policy} /> },
  ];
  const stacked: TableColumn<Policy>[] = [
    {
      key: "title", header: "Policy", width: proportional(1),
      renderCell: (policy) => (
        <StackedPolicyRow policy={policy} disabled={!canOpen} onOpen={onOpen} buttonRef={rowRef(policy.id)} />
      ),
    },
  ];

  if (policies.length === 0) {
    return (
      <EmptyState title="No policies yet" headingLevel={3}
        description={
          canManage
            ? "Create a policy to record who owns it, when it takes effect and when it is next reviewed."
            : "Policies added to the workspace appear here."
        } />
    );
  }

  const countText = needle
    ? `${visible.length} of ${policies.length} policies`
    : `${policies.length} ${policies.length === 1 ? "policy" : "policies"}`;

  return (
    <ContentStack>
      <FilterBar label="Filter policies" count={countText}>
        <TextInput label="Search policies" isLabelHidden type="search" startIcon="search" placeholder="Search policies"
          value={query} onChange={handleQueryChange} />
      </FilterBar>
      {visible.length === 0 ? (
        <EmptyState title="No policies match" headingLevel={3}
          description="Change the search to see more policies."
          actions={<Button label="Clear search" variant="secondary" onClick={() => handleQueryChange("")} />} />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Policies"
          data={visible}
          idKey="id"
          emptyState={false}
          columns={wide}
          narrowColumns={stacked}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={onRecentlySavedEnd}
        />
      )}
    </ContentStack>
  );
}
