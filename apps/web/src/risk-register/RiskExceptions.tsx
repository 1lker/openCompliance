import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import type { RiskException } from "./transport";

/** The check exceptions that name this risk, each linking to its check. Nothing is shown without any. */
export default function RiskExceptions({ exceptions }: { exceptions: RiskException[] }) {
  const headingId = useId();
  if (exceptions.length === 0) return null;
  return (
    <VStack gap={1}>
      <Text id={headingId} weight="semibold">Check exceptions</Text>
      <List aria-labelledby={headingId} density="compact">
        {exceptions.map((exception) => {
          const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
          return (
            <ListItem key={exception.id}
              label={<Link href={evidenceHref(exception.checkId)} hasUnderline>{exception.checkTitle}</Link>}
              description={(
                <VStack as="span" gap={1}>
                  <HStack gap={3} wrap="wrap" vAlign="center">
                    <ExceptionStateText state={exception.state} expiresAt={exception.expiresAt} />
                    {expiry && <DueText date={exception.expiresAt} state="none" prefix={expiry} />}
                  </HStack>
                  {exception.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                </VStack>
              )} />
          );
        })}
      </List>
    </VStack>
  );
}
