import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { evidenceHref } from "../overview-workflow/workflowState";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import type { RiskException } from "./transport";

/** The check exceptions that name this risk, each linking to its check. */
export default function RiskExceptions({ exceptions }: { exceptions: RiskException[] }) {
  return (
    <Region title="Check exceptions" headingId="risk-exceptions-heading"
      meta={exceptions.length > 0 ? String(exceptions.length) : undefined}>
      {exceptions.length === 0 ? (
        <EmptyState isCompact headingLevel={3} title="No check exceptions"
          description="Check exceptions that reference this risk appear here." />
      ) : (
        <List aria-labelledby="risk-exceptions-heading" hasDividers edge="flush">
          {exceptions.map((exception) => {
            const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
            return (
              <ListItem
                key={exception.id}
                label={<Link href={evidenceHref(exception.checkId)} hasUnderline>{exception.checkTitle}</Link>}
                description={(
                  <VStack as="span" gap={1}>
                    <HStack gap={3} wrap="wrap" vAlign="center">
                      <ExceptionStateText state={exception.state} expiresAt={exception.expiresAt} />
                      {expiry && <DueText date={exception.expiresAt} state="none" prefix={expiry} />}
                    </HStack>
                    {exception.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                  </VStack>
                )}
              />
            );
          })}
        </List>
      )}
    </Region>
  );
}
