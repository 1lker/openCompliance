import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { ControlScopeError } from "../controls/transport";
import { frameworkName } from "../framework-packs/frameworkFamilies";
import { formatPackEdition } from "../framework-packs/pack-display";
import { sameAccess } from "../shared/access";
import { formatDate } from "../ui/format";
import { ContentStack, PageFailure, TightStack } from "../ui/layout";
import { personName } from "../ui/personName";
import { describedItem, SearchPicker } from "../ui/pickers/SearchPicker";
import { Notice } from "../ui/states/Notice";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { carriedPack, type CarriedField, type EngagementCarryOver, type takenCounts } from "./carryOver";
import { dayBefore } from "./helpers";
import { listAuditEngagements } from "./transport";
import type { AuditEngagement } from "./types";

/** The earlier engagement a new one starts from: named while it is read, then with what it offered. */
export type EarlierEngagement = {
  id: string;
  title: string;
  status: "loading" | "error" | "ready";
  source?: EngagementCarryOver;
  /** The fields that keep what the operator changed by hand instead of what this engagement holds. */
  kept?: readonly CarriedField[];
  /** How many entries of each list this engagement brought. */
  taken?: ReturnType<typeof takenCounts>;
};

function dates({ asOfOn, periodFrom, periodUntil, revokedAt }: AuditEngagement) {
  const period = asOfOn ? formatDate(asOfOn) : `${formatDate(periodFrom)} – ${formatDate(dayBefore(periodUntil))}`;
  return revokedAt ? `${period} · ${translate("revoked")}` : period;
}

/** What was taken over, as counts of the kinds the earlier engagement brought. */
function takenOver({ source, taken }: EarlierEngagement): string[] {
  return ([
    ["scopeEntry", taken?.scopeEntry], ["control", taken?.control], ["policy", taken?.policy],
    ["vendor", taken?.vendor], ["request", source?.requests.length],
  ] as const).flatMap(([kind, count]) => (count ? [translate(`counts.${kind}`, { count, value: inlineCount(count) })] : []));
}

const listed = (items: string[]) => new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(items);

/** The kept fields by the name each has in the form. */
function keptFields(kept: readonly CarriedField[]): string {
  const names: Record<CarriedField, string> = {
    title: translate("engagementTitle"),
    type: translate("auditType"),
    period: translate("period"),
    firm: translate("auditorFirm"),
    pack: translate("frameworkPack"),
    scopeEntry: translate("programScope"),
    lead: translate("leadReviewer"),
    otherReviewers: translate("otherReviewers"),
    exportRestrictions: translate("exportRestrictions"),
    control: translate("keptControls"),
    policy: translate("policies"),
    vendor: translate("vendors"),
  };
  return translate("keptAsYouEnteredFields", { fields: listed(kept.map((field) => names[field])) });
}

/** That the framework's edition is not the earlier engagement's, while the form still holds the one that replaced it. */
function replacedEdition({ source }: EarlierEngagement, chosenPack: string | undefined): string[] {
  const pack = source?.engagement.frameworkPack;
  if (!pack || !source.frameworkEditionInUse || chosenPack !== carriedPack(source)) return [];
  return [translate("earlierFrameworkEditionWasReplaced", {
    name: frameworkName(pack), from: formatPackEdition(pack), to: formatPackEdition({ ...pack, edition: source.frameworkEditionInUse }),
  })];
}

/** Who and what the new engagement does not get, each by name with the reason. */
function notTakenOver({ reviewers, requests, leftOut }: EngagementCarryOver): string[] {
  const owners = new Map(requests.flatMap(({ owner, ownerAnswers }) => (owner && !ownerAnswers ? [[owner.id, personName(owner)]] : [])));
  const team = reviewers.filter(({ availability }) => availability === "available");
  return [
    ...reviewers.filter(({ availability }) => availability !== "available").map(({ person, availability }) =>
      translate(availability === "removed" ? "nameWasTakenOffTheEarlierAuditTeam" : "nameIsNoLongerAReviewer", { name: personName(person) })),
    ...(team.length > 0 && !team.some(({ lead }) => lead) ? [translate("theEarlierLeadIsNotTakenOver")] : []),
    ...[...owners.values()].map((name) => translate("nameCanNoLongerAnswerRequests", { name })),
    ...leftOut.map(({ title }) => translate("titleEndedWithTheEarlierPeriod", { title })),
  ];
}

/**
 * The earlier engagement a new one takes its scope, team and requests from, and what came of it. The form's own
 * fields hold what was taken over, so everything can still be changed.
 */
export function EarlierEngagementPicker({ access, value, chosenPack, disabled, onChoose, onRetry, onAccessError }: {
  access: WorkspaceAccess;
  value: EarlierEngagement | undefined;
  /** The key of the framework edition the form holds now. */
  chosenPack: string | undefined;
  disabled: boolean;
  onChoose: (engagement: AuditEngagement | null) => void;
  onRetry: () => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const kept = value?.kept ?? [];
  const taken = value ? takenOver(value) : [];
  const left = value?.source
    ? [...(kept.length > 0 ? [keptFields(kept)] : []), ...replacedEdition(value, chosenPack), ...notTakenOver(value.source), auditT("evidenceAnswersAndApprovalsStayBehind")]
    : [];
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
        <Notice status="info"
          title={taken.length > 0 ? auditT("takenOverItems", { items: listed(taken) }) : auditT("takenOverWithoutRecords")}>
          <TightStack>
            <Text type="label">{auditT("notTakenOver")}</Text>
            {left.map((line) => <Text key={line} as="p">{line}</Text>)}
          </TightStack>
        </Notice>
      )}
    </ContentStack>
  );
}
