import { inlineCount, translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import {
  type RiskAcceptance, type RiskOwnerAcceptance,
} from "../risk-register/acceptance";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { type PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import { AuditLifecycleText } from "./AuditStatus";
import { WrittenText } from "../ui/WrittenText";
import { pinnedRiskLabel, riskSelectionKey, type TargetDispositionSummary } from "./helpers";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import type { DispositionSelection, SelectedRisk } from "./types";
import { PinnedPages } from "./PinnedPages";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : translate("unknownMember")}</bdi>;

/** The state of the risk's acceptance, with the date its review falls on while that date still means something. */
function AcceptanceState({ acceptance, ownerAcceptance }: {
  acceptance: RiskAcceptance | null;
  ownerAcceptance: RiskOwnerAcceptance | null;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  if (acceptance === null) {
    if (ownerAcceptance !== null) {
      return <AuditLifecycleText kind="risk_acceptance" state="approved" detail={auditT("ownerSignOff")} />;
    }
    return <Text color="secondary">{auditT("noAcceptanceRecorded")}</Text>;
  }
  const dateLabel = acceptance.state === "approved" ? auditT("reviewOn")
    : acceptance.state === "review_due" ? auditT("reviewWasDue")
    : acceptance.state === "pending" || acceptance.state === "lapsed" ? auditT("requestedReviewOn") : null;
  const detail = dateLabel ? <>{dateLabel} <DateText value={acceptance.reviewOn} /></> : undefined;
  return <AuditLifecycleText kind="risk_acceptance" state={acceptance.state} detail={detail} />;
}

function OwnerAcceptance({ ownerAcceptance }: { ownerAcceptance: RiskOwnerAcceptance }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <TightStack>
      <Text type="label">{auditT("residualRiskAcceptance")}</Text>
      <InlineFacts
        items={[
          named(ownerAcceptance.acceptedBy),
          <DateText value={ownerAcceptance.acceptedAt} withTime />,
          auditT("riskOwner"),
        ]}
      />
    </TightStack>
  );
}

function Acceptance({ acceptance }: { acceptance: RiskAcceptance }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { decision, withdrawal } = acceptance;
  return (
    <ContentStack>
      <TightStack>
        <Text type="label">{auditT("proposal")}</Text>
        <InlineFacts
          items={[
            named(acceptance.proposedBy),
            <DateText value={acceptance.proposedAt} withTime />,
          ]}
        />
        <WrittenText as="p"><bdi>{acceptance.reason}</bdi></WrittenText>
      </TightStack>
      {decision && (
        <TightStack>
          <Text type="label">{decision.decision === "approved" ? auditT("decisionApproved") : auditT("decisionRejected")}</Text>
          <InlineFacts
            items={[
              named(decision.decidedBy),
              <DateText value={decision.decidedAt} withTime />,
              decision.singleOperator ? auditT("noIndependentApprover") : auditT("independentApprover"),
            ]}
          />
          <WrittenText as="p"><bdi>{decision.reason}</bdi></WrittenText>
        </TightStack>
      )}
      {withdrawal && (
        <TightStack>
          <Text type="label">{auditT("withdrawn")}</Text>
          <InlineFacts
            items={[
              named(withdrawal.withdrawnBy),
              <DateText value={withdrawal.withdrawnAt} withTime />,
            ]}
          />
        </TightStack>
      )}
    </ContentStack>
  );
}

function PinnedRisk({
  risk,
  disposition,
  onOpenFeedback,
}: {
  risk: SelectedRisk;
  disposition?: TargetDispositionSummary;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { acceptance, ownerAcceptance } = risk;
  const headingId = `pinned-risk-${risk.id}-heading`;
  const target: DispositionSelection = { kind: "risk", riskId: risk.id, revision: risk.revision };
  const label = pinnedRiskLabel(risk);
  return (
    <ContentStack>
      <InlineRow justify="between">
        <TightStack>
          <Heading level={3} id={headingId}><bdi>{risk.title}</bdi></Heading>
          <InlineFacts items={[auditT("revisionRevision", { revision: inlineCount(risk.revision) })]} />
          <AcceptanceState acceptance={acceptance} ownerAcceptance={ownerAcceptance} />
          {disposition && (
            <DispositionText
              disposition={disposition.disposition}
              reviewer={disposition.reviewerName}
            />
          )}
        </TightStack>
        {onOpenFeedback && (
          <MoreMenu
            label={auditT("reviewActionsForTitle", { title: risk.title })}
            alignment="end"
            items={[
              { label: auditT("recordDisposition"), onClick: () => onOpenFeedback(target, label, "disposition") },
              { label: auditT("openFollowUp"), onClick: () => onOpenFeedback(target, label, "follow_up") },
            ]}
          />
        )}
      </InlineRow>
      <Facts placement="page">
        <MetadataListItem label={auditT("owner")}><MemberPerson person={risk.owner} /></MetadataListItem>
        <MetadataListItem label={auditT("likelihood")}>{risk.likelihood ? translate("riskLevels." + risk.likelihood) : auditT("notAssessed")}</MetadataListItem>
        <MetadataListItem label={auditT("impact")}>{risk.impact ? translate("riskLevels." + risk.impact) : auditT("notAssessed")}</MetadataListItem>
        {acceptance ? (
          <MetadataListItem label={auditT("reason2")}>{auditT("acceptanceReason." + acceptance.reasonCode)}</MetadataListItem>
        ) : (
          <MetadataListItem label={auditT("treatment")}>{risk.treatment ? translate("treatmentStrategies." + risk.treatment.strategy) : auditT("notSet")}</MetadataListItem>
        )}
      </Facts>
      {ownerAcceptance && <OwnerAcceptance ownerAcceptance={ownerAcceptance} />}
      {acceptance && <Acceptance acceptance={acceptance} />}
    </ContentStack>
  );
}

/**
 * The risks the engagement selected, each with the acceptance it holds, read-only for the operator and for the
 * engagement's reviewer. Any risk of the register can be selected, so a risk may hold no acceptance and the
 * section is "Risks", not "Accepted risks".
 */
export default function PinnedRisks({
  items,
  dispositions,
  headingLevel = 2,
  onOpenFeedback,
}: {
  items: readonly SelectedRisk[];
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  headingLevel?: 2 | 3;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <Region
      title={auditT("risksValue", { value: inlineCount(items.length) })}
      headingId="pinned-risks-heading"
      level={headingLevel}
      description={auditT("risksFromTheRiskRegisterAtTheRevisionThe")}
    >
      <PinnedPages items={items} label={auditT("selectedRisks")}>
        {(shown) => (
          <DividerRows aria-label={auditT("selectedRisks")}>
            {shown.map((risk) => (
              <PinnedRisk
                key={risk.id}
                risk={risk}
                disposition={dispositions?.get(riskSelectionKey({ riskId: risk.id, revision: risk.revision }))}
                onOpenFeedback={onOpenFeedback}
              />
            ))}
          </DividerRows>
        )}
      </PinnedPages>
    </Region>
  );
}
