import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { controlRecordHref } from "../controls/links";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { ContentStack, Facts, TightStack } from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { FactAction } from "../ui/layout/FactAction";
import { OutcomeAttention, OutcomeBody, OutcomeDetails, OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { Person, personName } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { AboutReview } from "./AboutReview";
import { AccountRow } from "./AccountRow";
import { accountRisk, gapNote, systemGaps } from "./accountRisk";
import { reviewSentence } from "./reviewSentence";
import { systemLabel } from "./systems";
import type { AccessReviewDetail } from "./transport";
import { unlistedAccounts } from "./unlistedAccounts";

/** Sections the panel's steps go to. */
const SECTION = { changed: "review-changed", high: "review-kept-high", flagged: "review-kept-flagged", kept: "review-kept", about: "review-about" } as const;
/** Rows shown before the rest is one press away; accounts with nothing to look at need fewer. */
const PREVIEW = 8;
const PLAIN_PREVIEW = 4;

const latest = (dates: (string | null | undefined)[]) => dates.filter((date): date is string => Boolean(date)).sort().at(-1);

/** Who, when and where, beside a finished review; the dates its account lists were read stand at its end. */
export function FinishedReviewFacts({ detail, onAddEvidence }: {
  detail: AccessReviewDetail;
  /** Set for those who may add the review to a control as evidence; the controls show to nobody else. */
  onAddEvidence?: () => void;
}) {
  const { t } = useTranslation("access-reviews");
  const { review, accounts, evidence } = detail;
  const controls = evidence?.controls ?? [];
  const systems = [...new Set(accounts.flatMap((account) => account.provider ?? []))];
  const unlisted = unlistedAccounts(detail);
  return (
    <Facts placement="page">
      <MetadataListItem label={t("reviewer")}><Person person={review.reviewer} inline /></MetadataListItem>
      {review.systemReviewers.map(({ provider, reviewer }) => (
        <MetadataListItem key={provider} label={t("systemReviewer", { system: systemLabel(provider) })}>
          <Person person={reviewer} inline />
        </MetadataListItem>
      ))}
      {review.signedOffBy && (
        <MetadataListItem label={t("signedBy")}><Person person={review.signedOffBy} inline /></MetadataListItem>
      )}
      <MetadataListItem label={t("due")}><DateText value={review.dueOn} /></MetadataListItem>
      {review.repeat && <MetadataListItem label={t("repeat")}>{t(`repeats.${review.repeat.interval}`)}</MetadataListItem>}
      {review.repeat && <MetadataListItem label={t("nextReview")}><DateText value={review.repeat.nextOn} /></MetadataListItem>}
      {systems.length > 0 && (
        <MetadataListItem label={t("systems")}>
          <TightStack>
            {systems.map((id) => <Mark key={id} kind="connector" id={id} inline>{systemLabel(id)}</Mark>)}
          </TightStack>
        </MetadataListItem>
      )}
      {unlisted && <MetadataListItem label={t("notInList")}>{unlisted}</MetadataListItem>}
      {onAddEvidence && (
        <MetadataListItem label={t("evidenceFor")}>
          <TightStack>
            {controls.map((control) => (
              <TextLink key={control.id} href={controlRecordHref(control.id)}><bdi>{control.title}</bdi></TextLink>
            ))}
            <FactAction variant="ghost" label={controls.length > 0 ? t("evidenceAddAnother") : t("evidenceAddControl")} onClick={onAddEvidence} />
          </TightStack>
        </MetadataListItem>
      )}
    </Facts>
  );
}

/**
 * A signed-off review: what it came to, what changed, then what stayed and why, with the accounts someone should look
 * at twice before the ones with nothing unusual.
 */
export function FinishedReview({ detail }: { detail: AccessReviewDetail }) {
  const { t } = useTranslation("access-reviews");
  const { review, accounts } = detail;
  const { lead, rest, note } = reviewSentence(detail);
  // A reviewer of one system sees only its accounts, so nothing here may speak for the others.
  const inPart = (text: string) => (detail.allAccounts ? text : `${text} ${t("sentencePart")}`);
  const removed = accounts.filter((account) => account.state === "removed" || account.state === "removal_open");
  const changed = accounts.filter((account) => account.state === "changed");
  const kept = accounts.filter((account) => account.state === "kept");
  const keptWith = (attention: string) => kept.filter((account) => accountRisk(account, review).attention === attention);
  const keptGroups = [
    { key: "first", id: SECTION.flagged, title: t("keptFlagged"), rows: keptWith("first"), preview: PREVIEW },
    { key: "high", id: SECTION.high, title: t("keptHigh"), hint: t("highAccessHint"), rows: keptWith("high"), preview: PREVIEW },
    { key: "unknown", id: `${SECTION.kept}-unknown`, title: t("keptUnknown"), rows: keptWith("unknown"), preview: PREVIEW },
    { key: "plain", id: `${SECTION.kept}-plain`, title: t("keptPlain"), hint: t("usualAccessHint"), rows: keptWith("plain"), preview: PLAIN_PREVIEW },
    { key: "listed", id: `${SECTION.kept}-listed`, title: t("kept"), rows: keptWith("listed"), preview: PREVIEW },
  ].filter((group) => group.rows.length > 0);
  const gaps = systemGaps(accounts, review);
  const flagged = keptWith("first");
  const withoutReason = kept.filter((account) => !account.reason);
  const open = [
    ...(flagged.length > 0 ? [{
      key: "flagged", target: { sectionId: SECTION.flagged },
      label: t("openFlagged", { count: flagged.length, formattedCount: formatCount(flagged.length) }),
    }] : []),
    ...(withoutReason.length > 0 ? [{
      key: "reason", target: { sectionId: keptGroups.find((group) => group.rows.some((account) => !account.reason))!.id },
      label: t("openNoReason", { count: withoutReason.length, formattedCount: formatCount(withoutReason.length) }),
    }] : []),
  ];
  const decided = latest(accounts.map((account) => account.decidedAt));
  const applied = [...removed, ...changed];
  const steps: OutcomeStep[] = [
    { key: "list", label: t("stepList"), state: "done", date: review.asOf, target: { sectionId: SECTION.about } },
    ...(accounts.length > 0 ? [{
      key: "decided", label: t("stepDecided"), state: "done" as const, date: detail.allAccounts ? decided : undefined,
      target: { sectionId: keptGroups[0]?.id ?? SECTION.changed },
    }] : []),
    ...(applied.length > 0 ? [{
      key: "applied", label: t("stepApplied"), state: "done" as const, target: { sectionId: SECTION.changed },
      date: detail.allAccounts ? latest(applied.map((account) => account.removedOn ?? account.changedOn)) : undefined,
    }] : []),
    { key: "signed", label: t("signed"), state: "done", date: review.signedOffAt, target: { sectionId: SECTION.about },
      note: review.signedOffBy ? personName(review.signedOffBy) : undefined },
  ];

  return (
    <ContentStack>
      <OutcomePanel lead={lead} rest={rest}>
        {note && <OutcomeDetails><Text as="p" color="secondary">{note}</Text></OutcomeDetails>}
        {accounts.length > 0 && (
          <SegmentedBar isLead tone="solid" total={accounts.length} segments={[
            { label: t("removed"), count: removed.length, variant: "accent" as const },
            { label: t("changed"), count: changed.length, variant: "accent-soft" as const },
            { label: t("kept"), count: kept.length, variant: "neutral" as const },
          ]} />
        )}
        <OutcomeAttention items={open} />
        <OutcomeSteps label={t("steps")} steps={inOrderOfEvents(steps)} />
      </OutcomePanel>
      <OutcomeBody>
        <DecisionGroup id={SECTION.changed} title={t("whatChanged")} count={applied.length} empty={inPart(t("nothingChanged"))}>
          {applied.map((account) => <AccountRow key={account.id} account={account} detail={detail} gaps={gaps} />)}
        </DecisionGroup>
        {keptGroups.map((group) => (
          <DecisionGroup key={group.key} id={group.id} title={group.title} count={group.rows.length}
            hint={group.hint} note={gapNote(group.rows, gaps, review)} preview={group.preview}>
            {group.rows.map((account) => <AccountRow key={account.id} account={account} detail={detail} gaps={gaps} />)}
          </DecisionGroup>
        ))}
        {keptGroups.length === 0 && <DecisionGroup title={t("kept")} count={0} empty={inPart(t("noneKept"))} />}
        <AboutReview id={SECTION.about} detail={detail} />
      </OutcomeBody>
    </ContentStack>
  );
}
