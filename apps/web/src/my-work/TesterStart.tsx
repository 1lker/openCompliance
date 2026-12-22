import { useQuery } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { findingStatus } from "../external-findings/helpers";
import { getExternalFinding } from "../external-findings/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { HomeHeadline, HomeLeadAction, InlineFacts, InlineRow, ListRow, RowGoEnd, Rows, StartCard } from "../ui/layout";
import { WorkGlyph } from "../ui/MyWorkLayout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { myWorkKeys } from "./queries";
import { workRowHref } from "./transport";
import type { QueueRow } from "./WorkTable";

/**
 * The finding a penetration tester's My work opens with (DESIGN.md pattern 6): what was tested, where it stands, who
 * fixes it, and the report they record next. When it is all there is (`isAlone`), the page opens with it in one sentence. The queue's row is enough to draw the card; the facts join once the
 * finding is read, and a failed read leaves them out.
 */
export function TesterStart({ access, item, isAlone }: { access: WorkspaceAccess; item: QueueRow; isAlone: boolean }) {
  const { t } = useTranslation("workspace-admin");
  const detail = useQuery({
    queryKey: [...myWorkKeys.all(access), "finding-start", item.id],
    queryFn: ({ signal }) => getExternalFinding(item.id, undefined, withRequestTimeout(signal)),
    meta: { shellBackground: true },
  });
  const finding = detail.data;
  // The newest report: what the retest has to answer.
  const reports = finding?.reports.slice(0, 1) ?? [];
  const fixOwner = finding?.remediationOwner?.displayName.trim();
  const href = workRowHref(item, item.group, access);
  const isReport = item.primaryAction === "record_report";
  return (
    <StartCard
      headline={isAlone && <HomeHeadline lead={t(isReport ? "myWork.start.report" : "myWork.start.retest")} />}
      title={item.title}
      href={href}
      facts={finding && (
        <InlineRow>
          <LifecycleText kind="finding" state={findingStatus(finding, finding.reports)} />
          <InlineFacts
            items={[
              fixOwner && t("myWork.start.fixOwner", { name: fixOwner }),
              item.dueOn ? <DateText key="due" value={item.dueOn} /> : t("myWork.group.noDate"),
            ]}
          />
        </InlineRow>
      )}
      action={(
        <HomeLeadAction
          label={t(isReport ? "myWork.step.record_report" : "myWork.step.record_retest")}
          title={item.title}
          href={href}
        />
      )}
    >
      {item.detail && <WrittenText>{t("myWork.start.scope", { text: item.detail })}</WrittenText>}
      {reports.length > 0 && (
        <Rows aria-label={t("myWork.start.reports")}>
          {reports.map((report) => (
            <ListRow
              key={report.id}
              leading={<WorkGlyph kind="finding" />}
              title={t("myWork.start.latestReport")}
              meta={(
                <InlineFacts
                  items={[<Trans key="tested" ns="workspace-admin" i18nKey="myWork.start.lastTested" components={{ date: <DateText value={report.assessedOn} /> }} />]}
                />
              )}
              href={href}
              status={<RowGoEnd />}
            />
          ))}
        </Rows>
      )}
    </StartCard>
  );
}
