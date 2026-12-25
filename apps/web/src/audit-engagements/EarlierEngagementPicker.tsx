import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { ControlScopeError } from "../controls/transport";
import { sameAccess } from "../shared/access";
import { formatDate } from "../ui/format";
import { ContentStack, InlineFacts, PageFailure, TightStack } from "../ui/layout";
import { personName } from "../ui/personName";
import { describedItem, SearchPicker } from "../ui/pickers/SearchPicker";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import type { EngagementCarryOver } from "./carryOver";
import { dayBefore } from "./helpers";
import { listAuditEngagements } from "./transport";
import type { AuditEngagement } from "./types";

/** The earlier engagement a new one starts from: named while it is read, then with what it offered. */
export type EarlierEngagement = {
  id: string;
  title: string;
  status: "loading" | "error" | "ready";
  source?: EngagementCarryOver;
};

function dates({ asOfOn, periodFrom, periodUntil }: AuditEngagement) {
  return asOfOn ? formatDate(asOfOn) : `${formatDate(periodFrom)} – ${formatDate(dayBefore(periodUntil))}`;
}

/** What was taken over, as counts of the kinds the earlier engagement holds. */
function takenOver({ scopeEntries, controls, policies, vendors, requests }: EngagementCarryOver): string[] {
  return ([
    ["scopeEntry", scopeEntries.length], ["control", controls.length], ["policy", policies.length],
    ["vendor", vendors.length], ["request", requests.length],
  ] as const).filter(([, count]) => count > 0)
    .map(([kind, count]) => translate(`counts.${kind}`, { count, value: inlineCount(count) }));
}

/** Who and what the new engagement does not get, each by name with the reason. */
function notTakenOver({ reviewers, requests, leftOut }: EngagementCarryOver): string[] {
  const owners = new Map(requests.flatMap(({ owner, ownerAnswers }) => (owner && !ownerAnswers ? [[owner.id, personName(owner)]] : [])));
  return [
    ...reviewers.filter(({ availability }) => availability !== "available").map(({ person, availability }) =>
      translate(availability === "removed" ? "nameWasTakenOffTheEarlierAuditTeam" : "nameIsNoLongerAReviewer", { name: personName(person) })),
    ...[...owners.values()].map((name) => translate("nameCanNoLongerAnswerRequests", { name })),
    ...leftOut.map(({ title }) => translate("titleEndedWithTheEarlierPeriod", { title })),
  ];
}

/**
 * The earlier engagement a new one takes its scope, team and requests from, and what came of it. The form's own
 * fields hold what was taken over, so everything can still be changed.
 */
export function EarlierEngagementPicker({ access, value, disabled, onChoose, onRetry, onAccessError }: {
  access: WorkspaceAccess;
  value: EarlierEngagement | undefined;
  disabled: boolean;
  onChoose: (engagement: AuditEngagement | null) => void;
  onRetry: () => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const taken = value?.source ? takenOver(value.source) : [];
  const left = value?.source ? notTakenOver(value.source) : [];
  return (
    <ContentStack>
      <SearchPicker<AuditEngagement>
        access={access}
        label={auditT("startFromAnEarlierAudit")}
        labelTooltip={auditT("fillsInItsScopeTeamAndRequests")}
        isOptional
        isDisabled={disabled}
        value={value ? { id: value.id, label: value.title } : null}
        onChange={onChoose}
        toItem={(engagement) => describedItem(engagement.id, engagement.title, dates(engagement))}
        search={async (scope, text, signal) => {
          const page = await listAuditEngagements(undefined, signal, { q: text });
          if (!sameAccess(scope, page.access)) throw new ControlScopeError();
          return { items: page.engagements, hasMore: Boolean(page.nextAfter) };
        }}
        onAccessError={onAccessError}
        words={{
          placeholder: auditT("searchEngagements"),
          emptyList: auditT("noEarlierAudits"),
          noMatch: auditT("noEarlierAuditMatches"),
          moreMatch: auditT("searchByTitleToSeeMoreAudits"),
          moreOnOpen: auditT("searchByTitleToSeeMoreAudits"),
          loadFailed: auditT("earlierAuditsCouldNotBeLoaded"),
        }}
      />
      {value?.status === "loading" && <InlineTextSkeleton label={auditT("readingTheEarlierAudit")} />}
      {value?.status === "error" && (
        <PageFailure kind="load" title={auditT("theEarlierAuditCouldNotBeRead")} onRetry={onRetry} />
      )}
      {value?.source && (
        <TightStack>
          <Text type="label" role="status">{auditT("takenOver")}</Text>
          {taken.length > 0 && <InlineFacts tone="body" items={taken} />}
          <Text as="p" color="secondary">{auditT("evidenceAnswersAndApprovalsStayBehind")}</Text>
        </TightStack>
      )}
      {left.length > 0 && (
        <TightStack>
          <Text type="label">{auditT("notTakenOver")}</Text>
          {left.map((line) => <Text key={line} as="p">{line}</Text>)}
        </TightStack>
      )}
    </ContentStack>
  );
}
