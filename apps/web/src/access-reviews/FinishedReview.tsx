import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { ContentStack, Facts, InlineFacts, TightStack } from "../ui/layout";
import { DecisionFlags, DecisionGroup, DecisionLines, DecisionRow, DecisionValue } from "../ui/layout/DecisionRows";
import { OutcomeAttention, OutcomeBody, OutcomePanel, OutcomeSection, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { Mark } from "../ui/marks/Mark";
import { Person, personFact, personName } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { accountRisk } from "./accountRisk";
import { memberRole } from "./accountText";
import { reviewSentence, systemName } from "./reviewSentence";
import { serviceResponsible } from "./serviceAccounts";
import { systemLabel } from "./systems";
import type { AccessReviewAccount, AccessReviewDetail } from "./transport";

/** Sections the panel's steps go to. */
const SECTION = { changed: "review-changed", kept: "review-kept", about: "review-about" } as const;
/** Rows shown before the rest is one press away; accounts with nothing to look at need fewer. */
const PREVIEW = 8;
const PLAIN_PREVIEW = 4;

const latest = (dates: (string | null | undefined)[]) => dates.filter((date): date is string => Boolean(date)).sort().at(-1);

function AccountRow({ account, detail }: { account: AccessReviewAccount; detail: AccessReviewDetail }) {
  const { t } = useTranslation("access-reviews");
  const { review } = detail;
  const isMembers = review.source === "workspace_members";
  const isDone = account.state === "removed" || Boolean(account.changedOn);
  const role = account.role && isMembers ? memberRole(account.role) : account.role;
  const groups = account.groups?.length ? account.groups.join(", ") : null;
  const held = role ?? groups;
  const risk = accountRisk(account, review.asOf);
  const system = account.provider;
  const hasSeveralDeciders = new Set(detail.accounts.map((row) => row.decidedBy?.id)).size > 1;
  const recorder = account.removalRecordedBy ?? account.changeRecordedBy;
  const reference = account.removalReference ?? account.changeReference;
  const heldText = held ? (
    <DecisionValue detail={role && groups ? <bdi>{groups}</bdi> : null}>
      <bdi>{isDone ? t("wasRole", { role: held }) : held}</bdi>
    </DecisionValue>
  ) : system ? systemName(system) : null;
  return (
    <DecisionRow
      person={account.serviceAccount ? undefined : account.displayName ?? undefined}
      title={<bdi>{account.displayName ?? (isMembers ? t("unnamed") : account.account)}</bdi>}
      detail={<InlineFacts items={[
        account.serviceAccount && t("serviceAccount"),
        account.serviceAccount && t("serviceResponsible", { person: serviceResponsible(account.serviceAccount) }),
        !isMembers && account.displayName && account.account !== account.displayName && <bdi>{account.account}</bdi>,
        account.email && account.email !== account.account && <bdi>{account.email}</bdi>,
      ]} />}
      holds={(
        <>
          {system ? <Mark kind="connector" id={system} inline label={systemLabel(system)}>{heldText}</Mark> : heldText}
          <DecisionLines lines={[account.reason && <bdi>{account.reason}</bdi>]} />
          {!account.reason && (risk.attention === "first" || risk.attention === "high") && <DecisionFlags reasons={[t("noReason")]} />}
        </>
      )}
      note={isDone ? (
        <>
          <strong>{account.state === "removed" ? t("removed") : t("changed")} <DateText value={(account.removedOn ?? account.changedOn)!} /></strong>
          <InlineFacts items={[reference && <bdi>{reference}</bdi>, recorder && personFact(recorder)]} />
        </>
      ) : account.decidedAt && (
        <>
          <DecisionLines lines={[<>{t("kept")} <DateText value={account.decidedAt} /></>]} />
          {account.decidedBy && hasSeveralDeciders && personFact(account.decidedBy)}
        </>
      )}
      facts={(
        <>
          {!isDone && <DecisionFlags reasons={risk.flags} />}
          <DecisionLines lines={[
            account.lastActivity && <>{t("lastActive")} <DateText value={account.lastActivity} /></>,
            account.mfa ? t("enabledMfa") : isDone && account.mfa === false && t("disabledMfa"),
            ...risk.missing,
          ]} />
        </>
      )}
    />
  );
}

/** Who, when and where, beside a finished review; the dates its account lists were read stand at its end. */
export function FinishedReviewFacts({ detail }: { detail: AccessReviewDetail }) {
  const { t } = useTranslation("access-reviews");
  const { review, accounts } = detail;
  const systems = [...new Set(accounts.flatMap((account) => account.provider ?? []))];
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
            {systems.map((id) => <Mark key={id} kind="connector" id={id} inline>{systemName(id)}</Mark>)}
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
  const removed = accounts.filter((account) => account.state === "removed" || account.state === "removal_open");
  const changed = accounts.filter((account) => account.state === "changed");
  const kept = accounts.filter((account) => account.state === "kept");
  const keptWith = (attention: string) => kept.filter((account) => accountRisk(account, review.asOf).attention === attention);
  const keptGroups = [
    { key: "high", title: t("keptHigh"), hint: t("highAccessHint"), rows: keptWith("high"), preview: PREVIEW },
    { key: "first", title: t("keptFlagged"), rows: keptWith("first"), preview: PREVIEW },
    { key: "unknown", title: t("keptUnknown"), rows: keptWith("unknown"), preview: PREVIEW },
    { key: "plain", title: t("keptPlain"), rows: keptWith("plain"), preview: PLAIN_PREVIEW },
    { key: "listed", title: t("kept"), rows: keptWith("listed"), preview: PREVIEW },
  ].filter((group) => group.rows.length > 0);
  const flagged = keptWith("first");
  const withoutReason = [...flagged, ...keptWith("high")].filter((account) => !account.reason);
  const open = [
    flagged.length > 0 && t("openFlagged", { count: flagged.length, formattedCount: formatCount(flagged.length) }),
    withoutReason.length > 0 && t("openNoReason", { count: withoutReason.length, formattedCount: formatCount(withoutReason.length) }),
  ].filter((part): part is string => Boolean(part));
  const decided = latest(accounts.map((account) => account.decidedAt));
  const applied = [...removed, ...changed];
  const steps: OutcomeStep[] = [
    { key: "list", label: t("stepList"), state: "done", date: review.asOf, target: { sectionId: SECTION.about } },
    ...(accounts.length > 0 ? [{
      key: "decided", label: t("stepDecided"), state: "done" as const, date: decided,
      target: { sectionId: keptGroups.length > 0 ? SECTION.kept : SECTION.changed },
    }] : []),
    ...(applied.length > 0 ? [{
      key: "applied", label: t("stepApplied"), state: "done" as const, target: { sectionId: SECTION.changed },
      date: latest(applied.map((account) => account.removedOn ?? account.changedOn)),
    }] : []),
    { key: "signed", label: t("signed"), state: "done", date: review.signedOffAt, target: { sectionId: SECTION.about },
      note: review.signedOffBy ? personName(review.signedOffBy) : undefined },
  ];
  const fetched = [...new Map(accounts.flatMap((account) => (account.provider && account.fetchedAt ? [[account.provider, account.fetchedAt] as const] : [])))];

  return (
    <ContentStack>
      <OutcomePanel {...reviewSentence(detail)}>
        {accounts.length > 0 && (
          <SegmentedBar isLead tone="solid" total={accounts.length} segments={[
            { label: t("removed"), count: removed.length, variant: "accent" as const },
            { label: t("changed"), count: changed.length, variant: "accent-soft" as const },
            { label: t("kept"), count: kept.length, variant: "neutral" as const },
          ]} />
        )}
        {open.length > 0 && <OutcomeAttention target={{ sectionId: SECTION.kept }}>{open.join(", ")}</OutcomeAttention>}
        <OutcomeSteps label={t("steps")} steps={steps} />
      </OutcomePanel>
      <OutcomeBody>
        <DecisionGroup id={SECTION.changed} title={t("whatChanged")} count={applied.length} preview={PREVIEW} empty={t("nothingChanged")}>
          {applied.map((account) => <AccountRow key={account.id} account={account} detail={detail} />)}
        </DecisionGroup>
        {keptGroups.map((group, index) => (
          <DecisionGroup key={group.key} id={index === 0 ? SECTION.kept : undefined} title={group.title} count={group.rows.length}
            hint={group.hint} preview={group.preview}>
            {group.rows.map((account) => <AccountRow key={account.id} account={account} detail={detail} />)}
          </DecisionGroup>
        ))}
        {keptGroups.length === 0 && <DecisionGroup title={t("kept")} count={0} empty={t("noneKept")} />}
        <OutcomeSection id={SECTION.about} title={t("aboutReview")}>
          <Facts placement="peek">
            <MetadataListItem label={t("source")}>
              {review.source === "connected" ? t("sourceConnected")
                : review.sourceNote ? <bdi>{review.sourceNote}</bdi> : t("workspaceMembers")}
            </MetadataListItem>
            <MetadataListItem label={t("snapshot")}><DateText value={review.asOf} withTime /></MetadataListItem>
            {fetched.map(([provider, at]) => (
              <MetadataListItem key={provider} label={t("providerFetched", { system: systemLabel(provider) })}><DateText value={at} withTime /></MetadataListItem>
            ))}
            {review.signedOffAt && (
              <MetadataListItem label={t("signed")}><DateText value={review.signedOffAt} withTime />. {t("signedLocked")}</MetadataListItem>
            )}
          </Facts>
        </OutcomeSection>
      </OutcomeBody>
    </ContentStack>
  );
}
