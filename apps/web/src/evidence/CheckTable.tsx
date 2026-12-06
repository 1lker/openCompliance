import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import type { CheckSummary } from "../api";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { checkSubjectText, SELF_REPORTED } from "./CheckSourceFacts";

export function CheckTable({
  checks,
  selectedId,
  newestHref,
  olderHref,
  selectedButtonRef,
  onSelect,
}: {
  checks: CheckSummary[];
  selectedId: string;
  /** The first page, shown only while a later page is open. */
  newestHref?: string;
  /** The page after this one, shown only while one exists. */
  olderHref?: string;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (check: CheckSummary) => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="checks-heading" className="evidence-list-panel">
      <div className="evidence-list-header">
        <Heading level={2} id="checks-heading">Checks</Heading>
      </div>
      <Table
        aria-labelledby="checks-heading"
        data={checks}
        idKey="id"
        density="compact"
        columns={[
          {
            key: "title",
            header: "Check",
            width: proportional(1, { minWidth: 112 }),
            renderCell: (check) => (
              <Button
                aria-current={check.id === selectedId || undefined}
                aria-controls="check-detail"
                label={check.selfReported ? `${check.title} ${check.repository} ${SELF_REPORTED}` : `${check.title} ${check.repository}`}
                variant={check.id === selectedId ? "secondary" : "ghost"}
                width="100%"
                className="check-trigger"
                ref={check.id === selectedId ? selectedButtonRef : undefined}
                onClick={() => onSelect(check)}
              >
                <Text
                  type="label"
                  weight="semibold"
                  color={check.id === selectedId ? "accent" : "primary"}
                  display="block"
                >
                  {check.title}
                </Text>{" "}
                <Text
                  type="supporting"
                  color={check.id === selectedId ? "primary" : "secondary"}
                  display="block"
                  className={!check.selfReported && (!check.provider || check.provider === "github") ? "check-trigger-repo" : undefined}
                >
                  {checkSubjectText(check)}
                </Text>
              </Button>
            ),
          },
          {
            key: "status",
            header: "Status",
            width: pixel(CHECK_RESULT_COLUMN_WIDTH),
            renderCell: (check) => <CheckResultBadge result={check.status} />,
          },
        ]}
      />
      <HStack as="footer" gap={2} wrap="wrap" justify="between" vAlign="center" className="evidence-list-footer">
        <Text type="supporting" color="secondary">
          Showing {checks.length} {checks.length === 1 ? "check" : "checks"}, newest first
        </Text>
        {(newestHref || olderHref) && (
          <HStack gap={2} wrap="wrap" aria-label="Checks pages">
            {newestHref && <Button label="Newest checks" href={newestHref} variant="ghost" />}
            {olderHref && <Button label="Older checks" href={olderHref} variant="secondary" />}
          </HStack>
        )}
      </HStack>
    </VStack>
  );
}
