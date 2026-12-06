import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useMemo, useState, type Ref } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { Fact } from "../ui/Fact";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { Policy } from "./transport";
import { useNarrowViewport } from "./useNarrowViewport";

type Props = {
  policies: Policy[];
  canOpen: boolean;
  onOpen: (policy: Policy) => void;
  rowRef: (id: string) => Ref<HTMLButtonElement>;
};

function OpenPolicy({ policy, disabled, onOpen, buttonRef }: {
  policy: Policy; disabled: boolean; onOpen: (policy: Policy) => void; buttonRef: Ref<HTMLButtonElement>;
}) {
  return (
    <Button label={policy.title} variant="ghost" ref={buttonRef} isDisabled={disabled} className="policy-title-button"
      onClick={() => onOpen(policy)}>
      <Text type="label" weight="semibold" dir="auto">{policy.title}</Text>
    </Button>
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
 * Stacked row below 640 px: one full-row trigger keeping the touch target while preserving the standard gap between
 * the title and its state line, with at most three layers (title, state and review date, owner and earlier in-force
 * revision when one differs).
 */
function StackedPolicyRow({ policy, disabled, onOpen, buttonRef }: {
  policy: Policy; disabled: boolean; onOpen: (policy: Policy) => void; buttonRef: Ref<HTMLButtonElement>;
}) {
  const detailsId = useId();
  const priorInForce = priorInForceText(policy);
  const hasReviewDate = policy.inForceRevision !== null && policy.nextReviewOn !== null;
  const missingReviewDate = policy.inForceRevision !== null && policy.nextReviewOn === null;
  return (
    <Button
      label={policy.title}
      aria-label={policy.title}
      aria-describedby={detailsId}
      variant="ghost"
      width="100%"
      ref={buttonRef}
      isDisabled={disabled}
      className="policy-title-button"
      onClick={() => onOpen(policy)}
    >
      <VStack as="span" gap={1} hAlign="start" width="100%">
        <Text as="span" type="label" weight="semibold" dir="auto">{policy.title}</Text>
        <VStack as="span" gap={1} hAlign="start" width="100%" id={detailsId}>
          <HStack as="span" gap={3} wrap="wrap" vAlign="center">
            <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
            {hasReviewDate && <PolicyNextReview policy={policy} prefix="Next review" />}
          </HStack>
          <Text as="span" type="supporting" color="secondary" className="oc-facts-line">
            <Fact><bdi>{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi></Fact>
            {priorInForce && <Fact>{priorInForce}</Fact>}
            {missingReviewDate && <Fact>No review date</Fact>}
          </Text>
        </VStack>
      </VStack>
    </Button>
  );
}

export default function PolicyRegister({ policies, canOpen, onOpen, rowRef }: Props) {
  const [query, setQuery] = useState("");
  const narrow = useNarrowViewport();
  const needle = query.trim().toLocaleLowerCase();
  const visible = useMemo(
    () => (needle ? policies.filter(({ title }) => title.toLocaleLowerCase().includes(needle)) : policies),
    [policies, needle],
  );
  const open = (policy: Policy) => (
    <OpenPolicy policy={policy} disabled={!canOpen} onOpen={onOpen} buttonRef={rowRef(policy.id)} />
  );

  // Next review keeps a fixed 130 px so an overdue date never clips from 640 px up; the other columns share what
  // remains with minWidth 0 so all five fit without sideways scroll.
  const wide: TableColumn<Policy>[] = [
    { key: "title", header: "Policy", width: proportional(3, { minWidth: 0 }), renderCell: open },
    {
      key: "state", header: "State", width: proportional(2.1, { minWidth: 0 }),
      renderCell: (policy) => <PolicyStatus state={policy.currentState} revision={stateRevision(policy)} />,
    },
    {
      key: "inForce", header: "In force", width: proportional(1.6, { minWidth: 0 }),
      renderCell: (policy) => (
        <Text as="span" color={policy.inForceRevision === null ? "secondary" : undefined}>{inForceText(policy)}</Text>
      ),
    },
    { key: "owner", header: "Owner", width: proportional(1.8, { minWidth: 0 }),
      renderCell: (policy) => <MemberPerson person={policy.owner} /> },
    { key: "nextReview", header: "Next review", width: pixel(130),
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
        description="Create a policy to record who owns it, when it takes effect and when it is next reviewed." />
    );
  }

  return (
    <VStack gap={3} className="oc-whole-times">
      <HStack gap={3} wrap="wrap" vAlign="center" justify="between" role="search" aria-label="Filter policies">
        <div className="policy-search">
          <TextInput label="Search policies" isLabelHidden type="search" startIcon="search" placeholder="Search policies"
            value={query} onChange={setQuery} width="100%" />
        </div>
        <Text as="p" type="supporting" color="secondary" role="status" hasTabularNumbers>
          {needle ? `${visible.length} of ${policies.length} policies` : `${policies.length} ${policies.length === 1 ? "policy" : "policies"}`}
        </Text>
      </HStack>
      {visible.length === 0 ? (
        <EmptyState title="No policies match" headingLevel={3}
          description="Change the search to see more policies."
          actions={<Button label="Clear search" variant="secondary" onClick={() => setQuery("")} />} />
      ) : (
        <Table aria-label="Policies" data={visible} idKey="id" density="compact" dividers="rows" hasHover
          verticalAlign="middle" emptyState={false} columns={narrow ? stacked : wide} />
      )}
    </VStack>
  );
}
