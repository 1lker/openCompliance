import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { evidenceHref } from "../overview-workflow/workflowState";
import { InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { RiskException } from "./transport";

/** The check exceptions that name this risk, each linking to its check when the member can open evidence. */
export default function RiskExceptions({ access, exceptions }: { access: WorkspaceAccess; exceptions: RiskException[] }) {
  const canOpenEvidence = !lacksViewCapability(access, "evidence");
  return (
    <Region title="Check exceptions" headingId="risk-exceptions-heading"
      meta={exceptions.length > 0 ? String(exceptions.length) : undefined}>
      {exceptions.length === 0 ? (
        <EmptyState isCompact headingLevel={3} title="No check exceptions"
          description="Check exceptions that reference this risk appear here." />
      ) : (
        <Rows aria-labelledby="risk-exceptions-heading">
          {exceptions.map((exception) => {
            const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
            return (
              <ListItem
                key={exception.id}
                label={canOpenEvidence
                  ? <Link href={evidenceHref(exception.checkId)} hasUnderline>{exception.checkTitle}</Link>
                  : exception.checkTitle}
                description={(
                  <TightStack as="span">
                    <InlineRow>
                      <ExceptionStateText state={exception.state} expiresAt={exception.expiresAt} />
                      {expiry && <DueText date={exception.expiresAt} state="none" prefix={expiry} />}
                    </InlineRow>
                    {exception.singleOperator && <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>}
                  </TightStack>
                )}
              />
            );
          })}
        </Rows>
      )}
    </Region>
  );
}
