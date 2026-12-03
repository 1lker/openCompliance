import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import { useMemberPeople } from "../people/useMemberPeople";
import { Person } from "../ui/Person";
import type { Finding } from "./transport";

export interface FindingsListProps {
  findings: Finding[];
  selectedId: string | null;
  currentMemberId: string;
  nextAfter: string | null;
  loadingMore: boolean;
  loadMoreError: string;
  listHeadingRef: Ref<HTMLHeadingElement>;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (finding: Finding) => void;
  onLoadMore: () => void;
}

/** Master table of scoped external findings with cursor pagination. */
export function FindingsList({
  findings,
  selectedId,
  currentMemberId,
  nextAfter,
  loadingMore,
  loadMoreError,
  listHeadingRef,
  selectedButtonRef,
  onSelect,
  onLoadMore,
}: FindingsListProps) {
  const people = useMemberPeople(currentMemberId);
  return (
    <VStack as="section" gap={0} aria-labelledby="findings-list-heading" className="findings-list-panel">
      <div className="findings-list-header">
        <Heading level={2} id="findings-list-heading" tabIndex={-1} ref={listHeadingRef}>
          Findings
        </Heading>
      </div>
      <div className="findings-table-scroll">
        <Table
          aria-labelledby="findings-list-heading"
          data={findings}
          idKey="id"
          density="compact"
          emptyState={false}
          columns={[
            {
              key: "title",
              header: "Finding",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (finding) => {
                const isSelected = finding.id === selectedId;
                return (
                  <Button
                    aria-current={isSelected ? "true" : undefined}
                    aria-controls="finding-detail"
                    label={`${finding.title} ${finding.id}`}
                    variant={isSelected ? "secondary" : "ghost"}
                    width="100%"
                    className="finding-trigger"
                    ref={isSelected ? selectedButtonRef : undefined}
                    onClick={() => onSelect(finding)}
                  >
                    <Text
                      type="label"
                      weight="semibold"
                      color={isSelected ? "accent" : "primary"}
                      display="block"
                    >
                      {finding.title}
                    </Text>
                  </Button>
                );
              },
            },
            {
              key: "testerMemberId",
              header: "Assigned tester",
              width: pixel(140),
              renderCell: (finding) => (
                <Person {...people(finding.testerMemberId)} />
              ),
            },
          ]}
        />
      </div>
      {(nextAfter !== null || loadMoreError) && (
        <VStack gap={2} className="findings-list-footer">
          {loadMoreError && (
            <Text as="p" role="alert" type="supporting" className="workspace-action-error">
              {loadMoreError}
            </Text>
          )}
          {nextAfter !== null && (
            <Button
              label="Load more findings"
              variant="secondary"
              size="sm"
              isLoading={loadingMore}
              isDisabled={loadingMore}
              onClick={onLoadMore}
            />
          )}
        </VStack>
      )}
    </VStack>
  );
}
