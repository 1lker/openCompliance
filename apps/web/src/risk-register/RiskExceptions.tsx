import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { testTitle } from "../i18n/testTitles";
import { evidenceHref } from "../overview-workflow/workflowState";
import { InlineRow, Rows, TightStack } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { RiskException } from "./transport";

/**
 * The check exceptions that name this risk, each linking to its check when the member can open evidence.
 * The Exceptions tab only exists while a check exception names the risk, so the tab label is the heading.
 */
export default function RiskExceptions({ access, exceptions }: { access: WorkspaceAccess; exceptions: RiskException[] }) {
  const { t } = useTranslation("policies-risks-checks");
  const canOpenEvidence = !lacksViewCapability(access, "evidence");
  if (exceptions.length === 0) return null;
  return (
    <Rows aria-label={t("risks.checkExceptions")}>
      {exceptions.map((exception) => {
        const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
        return (
          <ListItem
            key={exception.id}
            label={canOpenEvidence
              ? <Link href={evidenceHref(exception.checkId)}>{testTitle(exception.checkTitle)}</Link>
              : testTitle(exception.checkTitle)}
            description={(
              <TightStack as="span">
                <InlineRow>
                  <ExceptionStateText state={exception.state} expiresAt={exception.expiresAt} />
                  {expiry && <DueText date={exception.expiresAt} state="none" prefix={expiry} isExact />}
                </InlineRow>
                {exception.singleOperator && <Text type="supporting" color="secondary">{t("exceptions.noIndependentApprover")}</Text>}
              </TightStack>
            )}
          />
        );
      })}
    </Rows>
  );
}
