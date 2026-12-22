import { useQuery } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { findingStatus } from "../external-findings/helpers";
import { getExternalFinding } from "../external-findings/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { HomeLeadAction, InlineFacts, StartCard } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { myWorkKeys } from "./queries";
import { workRowHref } from "./transport";
import type { QueueRow } from "./WorkTable";

/**
 * The finding a penetration tester's My work opens with (DESIGN.md pattern 6): what was tested, where it stands, who
 * fixes it, and the report they record next. The queue's row is enough to draw the card; the facts join once the
 * finding is read, and a failed read leaves them out.
 */
export function TesterStart({ access, item }: { access: WorkspaceAccess; item: QueueRow }) {
  const { t } = useTranslation("workspace-admin");
  const detail = useQuery({
    queryKey: [...myWorkKeys.all(access), "finding-start", item.id],
    queryFn: ({ signal }) => getExternalFinding(item.id, undefined, withRequestTimeout(signal)),
    meta: { shellBackground: true },
  });
  const finding = detail.data;
  const tested = finding?.reports[0]?.assessedOn;
  const fixOwner = finding?.remediationOwner?.displayName.trim();
  const href = workRowHref(item, item.group, access);
  return (
    <StartCard
      title={item.title}
      href={href}
      facts={finding && (
        <InlineFacts
          items={[
            <LifecycleText key="status" kind="finding" state={findingStatus(finding, finding.reports)} />,
            tested && <Trans key="tested" ns="workspace-admin" i18nKey="myWork.start.lastTested" components={{ date: <DateText value={tested} /> }} />,
            <DueText key="due" date={item.dueOn} state="none" />,
            fixOwner && t("myWork.start.fixOwner", { name: fixOwner }),
          ]}
        />
      )}
      action={(
        <HomeLeadAction
          label={t(item.primaryAction === "record_report" ? "myWork.step.record_report" : "myWork.step.record_retest")}
          title={item.title}
          href={href}
        />
      )}
    >
      {item.detail && <WrittenText>{item.detail}</WrittenText>}
    </StartCard>
  );
}
