import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { accessEndFacts, hasAccessEnd, EngagementPeriodText } from "../audit-engagements/EngagementList";
import { assuranceLabel, isAuditTypeStated } from "../audit-engagements/assurance";
import { engagementHref } from "../audit-engagements/helpers";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { getAuditEngagement } from "../audit-engagements/transport";
import { inlineCount, translate as auditText } from "../i18n/auditEngagements";
import { withRequestTimeout } from "../shared/timeouts";
import { formatCount } from "../ui/format";
import {
  HomeHeadline, HomeLeadAction, HomeNote, InlineFacts, ListRow, RowGoEnd, Rows, StackedBar, StartCard, StatLegend, type HomeSwatch,
} from "../ui/layout";
import { DateText } from "../ui/DateText";
import { WorkGlyph } from "../ui/MyWorkLayout";
import { workItemHref, workRowHref, type WorkItem } from "./transport";
import type { QueueRow } from "./WorkTable";

/** How many answered requests the card names before one line for the rest. */
const ANSWERED_LIMIT = 3;

/** What an answered request sampled, from the second line the API writes: "Answer to review · <name> · <audit>". */
function sampledName(request: WorkItem, engagement: string): string | null {
  const facts = (request.detail ?? "").split(" · ").slice(1).join(" · ");
  const audit = ` · ${engagement}`;
  return facts.endsWith(audit) ? facts.slice(0, -audit.length) : null;
}

/**
 * The engagement an auditor's My work opens with (DESIGN.md pattern 6): which audit it is and until when they have
 * access, how far their review is, and what waits for them, each line a link to where it is done. The queue's row is
 * enough to draw the card; when it is all there is (`isAlone`), the page opens with what waits in one sentence; the facts join once the engagement is read, and a failed read leaves them out.
 */
export function ReviewerStart({ access, item, answers, isAlone }: {
  access: WorkspaceAccess;
  item: QueueRow;
  /** The queue's answered requests of this engagement, which wait for the auditor's decision. */
  answers: WorkItem[];
  isAlone: boolean;
}) {
  const { t } = useTranslation("workspace-admin");
  const detail = useQuery({
    queryKey: [...auditEngagementKeys.all(access), item.id, "start"],
    queryFn: ({ signal }) => getAuditEngagement(item.id, withRequestTimeout(signal)),
    meta: { shellBackground: true },
  });
  const engagement = detail.data?.engagement;
  const summary = detail.data?.reviewSummary;
  const followUps = engagement?.answeredFollowUps ?? 0;
  const toReview = summary?.waitingForReview ?? 0;
  const parts: { key: string; label: string; count: number; swatch: HomeSwatch }[] = summary ? [
    { key: "accepted", label: auditText("accepted"), count: summary.accepted, swatch: "passed" },
    { key: "flagged", label: auditText("flagged"), count: summary.flagged, swatch: "failed" },
    { key: "waiting", label: auditText("waitingForReview"), count: summary.waitingForReview, swatch: "rest" },
    { key: "notProvided", label: auditText("notProvided"), count: summary.notProvided, swatch: "insufficient" },
  ] : [];
  const counted = parts.filter((part) => part.count > 0);
  const sectionHref = (section: "evidence" | "requests" | "feedback") => engagementHref({ engagementId: item.id, section });
  const recordHref = workRowHref(item, item.group, access);
  // The button goes to the first kind of work that waits; with nothing waiting it opens the engagement.
  const nextHref = toReview > 0 ? sectionHref("evidence")
    : answers.length > 0 ? sectionHref("requests")
    : followUps > 0 ? sectionHref("feedback") : null;
  const isRead = detail.isSuccess;
  const waiting = toReview + answers.length + followUps;
  const headline = waiting > 0
    ? t("myWork.start.things", { count: waiting, value: formatCount(waiting) })
    : t("myWork.start.nothingWaits");
  return (
    <StartCard
      headline={isAlone && !detail.isError && <HomeHeadline lead={isRead ? headline : undefined} />}
      title={item.title}
      href={recordHref}
      facts={engagement && (
        <InlineFacts
          items={[
            isAuditTypeStated(engagement.assuranceType) && assuranceLabel(engagement.assuranceType),
            <EngagementPeriodText key="period" engagement={engagement} />,
            ...(hasAccessEnd(engagement) ? accessEndFacts(engagement) : []),
            engagement.invitedByDisplayName
              && auditText("invitedByInvitedByDisplayName", { invitedByDisplayName: engagement.invitedByDisplayName }),
            // The access end above is this item's due date: one date reads once.
            !hasAccessEnd(engagement) && (item.dueOn ? <DateText key="due" value={item.dueOn} /> : t("myWork.group.noDate")),
          ]}
        />
      )}
      action={(
        <HomeLeadAction
          label={isRead && !nextHref ? t("myWork.start.openAudit") : t("myWork.step.review_audit")}
          title={item.title}
          href={nextHref ?? recordHref}
        />
      )}
      progress={counted.length > 0 && (
        <>
          <StackedBar parts={counted} />
          {/* What waits is the first row above; the bar leaves it as its empty rest. */}
          <StatLegend label={auditText("reviewSummary")} items={counted.filter((part) => part.key !== "waiting")} />
        </>
      )}
    >
      {nextHref ? (
        <Rows aria-label={t("myWork.start.waiting")}>
          {toReview > 0 && (
            <ListRow
              leading={<WorkGlyph kind="engagement" />}
              title={auditText("quantityToReview", {
                quantity: auditText("counts.item", { count: toReview, value: inlineCount(toReview) }),
              })}
              href={sectionHref("evidence")}
              status={<RowGoEnd />}
            />
          )}
          {answers.slice(0, ANSWERED_LIMIT).map((request) => (
            <ListRow
              key={request.id}
              leading={<WorkGlyph kind="evidence_request" />}
              title={request.title}
              meta={<InlineFacts items={[sampledName(request, item.title), t("myWork.start.answered")].filter(Boolean)} />}
              href={workItemHref(request, access)}
              status={<RowGoEnd />}
            />
          ))}
          {answers.length > ANSWERED_LIMIT && (
            <ListRow
              leading={<WorkGlyph kind="evidence_request" />}
              title={t("myWork.start.moreAnswers", { value: formatCount(answers.length - ANSWERED_LIMIT) })}
              href={sectionHref("requests")}
              status={<RowGoEnd />}
            />
          )}
          {followUps > 0 && (
            <ListRow
              leading={<WorkGlyph kind="review_follow_up" />}
              title={auditText("counts.answeredFollowUp", { count: followUps, value: inlineCount(followUps) })}
              href={sectionHref("feedback")}
              status={<RowGoEnd />}
            />
          )}
        </Rows>
      ) : isRead && !isAlone && <HomeNote>{t("myWork.start.nothingWaits")}</HomeNote>}
    </StartCard>
  );
}
