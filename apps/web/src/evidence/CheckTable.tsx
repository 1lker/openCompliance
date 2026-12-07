import { Button } from "@astryxdesign/core/Button";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import type { CheckSummary } from "../api";
import { Actions, InlineRow, MachineText, Region, RegisterTable, TableRowButton, TightStack } from "../ui/layout";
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
  const columns: TableColumn<CheckSummary>[] = [
    {
      key: "title",
      header: "Check",
      width: proportional(1, { minWidth: 112 }),
      renderCell: (check) => {
        const selected = check.id === selectedId;
        const isGitHubRepo = !check.selfReported && (!check.provider || check.provider === "github");
        return (
          <TableRowButton
            selected={selected}
            aria-controls="check-detail"
            label={check.selfReported ? `${check.title} ${check.repository} ${SELF_REPORTED}` : `${check.title} ${check.repository}`}
            buttonRef={selected ? selectedButtonRef : undefined}
            onClick={() => onSelect(check)}
          >
            <TightStack as="span">
              <Text
                type="label"
                weight="semibold"
                color={selected ? "accent" : "primary"}
                display="block"
              >
                {check.title}
              </Text>
              {" "}
              {isGitHubRepo ? (
                <MachineText
                  as="span"
                  type="supporting"
                  color={selected ? "primary" : "secondary"}
                >
                  {checkSubjectText(check)}
                </MachineText>
              ) : (
                <Text
                  as="span"
                  type="supporting"
                  color={selected ? "primary" : "secondary"}
                  display="block"
                >
                  {checkSubjectText(check)}
                </Text>
              )}
            </TightStack>
          </TableRowButton>
        );
      },
    },
    {
      key: "status",
      header: "Status",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (check) => <CheckResultBadge result={check.status} />,
    },
  ];

  const footer = (
    <InlineRow justify="between">
      <Text type="supporting" color="secondary">
        Showing {checks.length} {checks.length === 1 ? "check" : "checks"}, newest first
      </Text>
      {(newestHref || olderHref) && (
        <Actions aria-label="Checks pages">
          {newestHref && <Button label="Newest checks" href={newestHref} variant="ghost" />}
          {olderHref && <Button label="Older checks" href={olderHref} variant="secondary" />}
        </Actions>
      )}
    </InlineRow>
  );

  return (
    <Region title="Checks" headingId="checks-heading">
      <RegisterTable
        kind="log"
        hasHover={false}
        aria-labelledby="checks-heading"
        data={checks}
        idKey="id"
        columns={columns}
        pagination={footer}
      />
    </Region>
  );
}
