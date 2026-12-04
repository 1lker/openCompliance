import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo, useState, type Ref } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { Policy } from "./transport";
import { useNarrowViewport } from "./useNarrowViewport";

type Props = {
  policies: Policy[];
  canOpen: boolean;
  canCreate: boolean;
  onOpen: (policy: Policy) => void;
  onCreate: () => void;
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

function inForceText(policy: Policy) {
  return policy.inForceRevision === null ? "Nothing in force" : `Revision ${policy.inForceRevision}`;
}

export default function PolicyRegister({ policies, canOpen, canCreate, onOpen, onCreate, rowRef }: Props) {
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

  const wide: TableColumn<Policy>[] = [
    { key: "title", header: "Policy", width: proportional(2, { minWidth: 180 }), renderCell: open },
    { key: "state", header: "State", width: proportional(1, { minWidth: 150 }),
      renderCell: (policy) => <PolicyStatus state={policy.currentState} revision={policy.currentRevision} /> },
    { key: "inForce", header: "In force", width: pixel(120),
      renderCell: (policy) => <Text as="span" type="supporting">{inForceText(policy)}</Text> },
    { key: "owner", header: "Owner", width: proportional(1, { minWidth: 120 }),
      renderCell: (policy) => <MemberPerson person={policy.owner} memberId={policy.ownerMemberId} /> },
    { key: "nextReview", header: "Next review", width: pixel(240),
      renderCell: (policy) => <PolicyNextReview policy={policy} /> },
  ];
  const stacked: TableColumn<Policy>[] = [
    {
      key: "title", header: "Policy", width: proportional(1),
      renderCell: (policy) => (
        <VStack gap={1} hAlign="start">
          {open(policy)}
          <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />
          <Text as="span" type="supporting" color="secondary">
            <bdi>{personInSentence(policy.owner ?? policy.ownerMemberId)}</bdi> · {inForceText(policy)} in force
          </Text>
          <PolicyNextReview policy={policy} />
        </VStack>
      ),
    },
  ];

  if (policies.length === 0) {
    return (
      <EmptyState title="No policies yet" headingLevel={2}
        description="Create a policy to record who owns it, when it takes effect and when it is next reviewed."
        actions={canCreate ? <Button label="New policy" variant="secondary" onClick={onCreate} /> : undefined} />
    );
  }

  return (
    <VStack gap={3}>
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
        <EmptyState title="No policies match" headingLevel={2}
          description="Change the search to see more policies."
          actions={<Button label="Clear search" variant="secondary" onClick={() => setQuery("")} />} />
      ) : (
        <div className="policy-register-scroll">
          <Table aria-label="Policies" data={visible} idKey="id" density="compact" emptyState={false}
            columns={narrow ? stacked : wide} />
        </div>
      )}
    </VStack>
  );
}
