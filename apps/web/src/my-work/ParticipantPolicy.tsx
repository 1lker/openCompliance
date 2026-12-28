import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { assignmentLanguage, assignmentTitle, textIn } from "../policies/secondText";
import type { Assignment } from "../policy-acknowledgements/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { HomeLeadAction, InlineFacts, StartCard } from "../ui/layout";
import { firstSentenceLine, withoutTitleHeading } from "../ui/forms/markdownSource";
import { WrittenText } from "../ui/WrittenText";
import { myWorkKeys } from "./queries";
import { workRowHref } from "./transport";
import { Why, type QueueRow } from "./WorkTable";

/** Longest preview of a policy on the start card, in characters. */
const PREVIEW_MAX = 180;

/**
 * The policy a participant reads next, on the surface an outside role's My work opens with (`StartCard`).
 * Only the leading assignment needs a preview. The full revision and acknowledgement stay on Assigned policies.
 */
export function ParticipantPolicy({ access, item, assignment, asOf }: {
  access: WorkspaceAccess;
  item: QueueRow;
  assignment: Assignment;
  asOf: string;
}) {
  const { t } = useTranslation("workspace-admin");
  const title = assignment.languages ? assignmentTitle(assignment) : item.title;
  const language = assignmentLanguage(assignment);
  const preview = useQuery({
    queryKey: [...myWorkKeys.all(access), "policy-preview", assignment.id, assignment.revisionDigest, language],
    queryFn: async ({ signal }) => {
      const { readAssignedPolicy } = await import("../policy-acknowledgements/transport");
      const detail = await readAssignedPolicy(access, assignment, withRequestTimeout(signal));
      if (detail.assignment.acknowledgedAt || detail.policy.revisionDigest !== assignment.revisionDigest) return null;
      const text = firstSentenceLine(withoutTitleHeading(textIn(detail.policy, language).content, title, { plainTemplateTitle: true }));
      const chars = Array.from(text);
      return chars.length > PREVIEW_MAX ? chars.slice(0, PREVIEW_MAX).join("").trimEnd() + "…" : text;
    },
    retry: false,
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
  });
  const href = workRowHref(item, item.group, access);
  return (
    <StartCard
      title={title}
      href={href}
      facts={(
        <>
          <InlineFacts
            items={[
              t("myWork.step.acknowledge_policy"),
              <Trans
                key="assigned"
                ns="workspace-admin"
                i18nKey="myWork.assigned"
                values={{ revision: formatInlineCount(assignment.revision) }}
                components={{ date: <DateText value={assignment.assignedAt} /> }}
              />,
            ]}
          />
          {item.dueOn && <Why item={item} asOf={asOf} />}
        </>
      )}
      action={<HomeLeadAction label={t("myWork.openPolicy")} title={title} href={href} />}
    >
      {preview.isSuccess && preview.data && <WrittenText>{preview.data}</WrittenText>}
    </StartCard>
  );
}
