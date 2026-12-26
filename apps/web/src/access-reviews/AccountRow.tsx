import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineFacts, TightStack } from "../ui/layout";
import { DecisionDone, DecisionFlags, DecisionLines, DecisionRow, DecisionValue, type DecisionSelection } from "../ui/layout/DecisionRows";
import { Mark } from "../ui/marks/Mark";
import { Identifier } from "../ui/Identifier";
import { personFact } from "../ui/Person";
import { accountRisk, lastActivityLabel, type SystemGaps } from "./accountRisk";
import { memberRole, systemName, unnamedMembers } from "./accountText";
import { EarlierDecisions } from "./EarlierDecisions";
import { serviceResponsible } from "./serviceAccounts";
import { systemLabel } from "./systems";
import type { AccessReviewAccount, AccessReviewDetail } from "./transport";

/**
 * One account of a review: who it is, what it holds, and what stands out about it or came of it. An open review adds
 * the row's buttons (`end`) and opens the decision from the name (`onOpen`); its dialog holds the other facts, so only
 * a row that opens none keeps them behind its arrow.
 */
export function AccountRow({ account, detail, gaps, end, likelyKept, ownDecider, selection, isBusy, rowId, openHref, onOpen }: {
  account: AccessReviewAccount;
  detail: AccessReviewDetail;
  /** What the note over the row's group already says its system left out; without it the row names every gap itself. */
  gaps?: SystemGaps;
  end?: ReactNode;
  /** Nothing speaks against keeping the access, so the last of the row's buttons, Keep, stands out. */
  likelyKept?: boolean;
  /** Who decides on the reader's own account, when it still waits for that. */
  ownDecider?: string;
  /** Lets the account join a decision on several. */
  selection?: DecisionSelection;
  isBusy?: boolean;
  rowId?: string;
  /** The page's own address, for the name's link while `onOpen` opens the decision over it. */
  openHref?: string;
  onOpen?: () => void;
}) {
  const { t } = useTranslation("access-reviews");
  const { review } = detail;
  const isMembers = review.source === "workspace_members";
  const isOpenReview = review.status === "in_review";
  const isUndecided = account.state === "to_decide";
  const isPending = account.state === "removal_open" || (account.state === "changed" && !account.changedOn);
  const isDone = account.state === "removed" || Boolean(account.changedOn);
  const role = account.role && isMembers ? memberRole(account.role) : account.role;
  const groups = account.groups?.length ? account.groups.join(", ") : null;
  const held = role ?? groups;
  const risk = accountRisk(account, review);
  const system = account.provider;
  const recorder = account.removalRecordedBy ?? account.changeRecordedBy;
  const decided = account.decidedBy && account.decidedAt && <>{personFact(account.decidedBy)}, <DateText value={account.decidedAt} /></>;
  const reference = account.removalReference ?? account.changeReference;
  // An account that waits for a decision shows every fact the decision rests on.
  const isWaiting = isOpenReview && isUndecided;
  const unknown = (key: (typeof risk.missing)[number]["key"]) => risk.missing.find((fact) => fact.key === key)?.text;
  const lastUse = account.lastActivity && <>{lastActivityLabel(account)} <DateText value={account.lastActivity} /></>;
  const mfa = unknown("mfa") ?? (account.mfa != null && t(account.mfa ? "enabledMfa" : "noMfa"));
  // A decided account of an open review keeps the facts its decision rested on in sight.
  const decidedOn = isOpenReview && !isUndecided && <DecisionLines lines={[mfa, unknown("activity") ?? lastUse]} />;
  const left = (
    <>
      <DecisionFlags reasons={risk.departure ? [risk.departure] : []} />
      <DecisionLines lines={[account.departure?.hrActive && t("personHrActive")]} />
    </>
  );
  const missing = gaps
    ? risk.missing.filter(({ key }) => key !== "reach" && (!system || !gaps.get(system)?.has(key)))
    : risk.missing;
  const group = unnamedMembers(account);
  const name = <bdi>{group?.kind ?? account.displayName ?? (isMembers ? t("unnamed") : account.account)}</bdi>;
  const heldText = held ? (
    <DecisionValue detail={role && groups ? <bdi>{groups}</bdi> : null}>
      <bdi>{isDone ? t("wasRole", { role: held }) : held}</bdi>
    </DecisionValue>
  ) : system ? systemName(system) : null;
  return (
    <DecisionRow
      id={rowId}
      person={account.serviceAccount ? undefined : account.displayName ?? undefined}
      isService={Boolean(account.serviceAccount)}
      isGroup={Boolean(group)}
      isBusy={isBusy}
      selection={selection}
      title={onOpen && openHref ? (
        <Link href={openHref} onClick={(event) => {
          event.preventDefault();
          onOpen();
        }}>{name}</Link>
      ) : name}
      detail={<InlineFacts items={[
        account.serviceAccount && t("serviceAccount"),
        account.serviceAccount && t("serviceResponsible", { person: serviceResponsible(account.serviceAccount) }),
        !isMembers && account.displayName && account.account !== account.displayName && <bdi>{account.account}</bdi>,
        group && (group.isId ? <Identifier value={group.name} label={t("groupId")} /> : <bdi>{group.name}</bdi>),
        account.email && account.email !== account.account && <bdi>{account.email}</bdi>,
      ]} />}
      holds={(
        <>
          {system ? <Mark kind="connector" id={system} inline label={systemLabel(system)}>{heldText}</Mark> : heldText}
          <DecisionLines lines={[account.reason && <bdi>{account.reason}</bdi>, isWaiting && unknown("reach") && t("heldReachUnknown")]} />
          {!account.reason && !isUndecided && (risk.attention === "first" || risk.attention === "high"
            ? <DecisionFlags reasons={[t("noReason")]} />
            : <DecisionLines lines={[t("noReason")]} />)}
        </>
      )}
      note={isDone ? (
        <>
          <DecisionDone reference={reference && <bdi>{reference}</bdi>}>
            {account.state === "removed" ? t("removed") : t("changed")} <DateText value={(account.removedOn ?? account.changedOn)!} />
          </DecisionDone>
          {left}
          {decidedOn}
        </>
      ) : isPending ? (
        <>
          <DecisionFlags reasons={[t(account.state === "changed" ? "changeRequested" : "removalOpen")]} />
          <DecisionLines lines={[decided]} />
          {left}
          {decidedOn}
        </>
      ) : isOpenReview && account.state === "kept" ? (
        <>
          <DecisionValue>{t("kept")}</DecisionValue>
          <DecisionFlags reasons={risk.departure ? [risk.departure] : []} />
          <DecisionLines lines={[account.departure?.hrActive && t("personHrActive"), decided, system && !account.isMember && t("needsConfirmation")]} />
          {decidedOn}
        </>
      ) : isWaiting ? (
        // Who left comes first, then always the same two facts in the same order, so a list of accounts is scanned and not read.
        <>
          <DecisionFlags reasons={[...(risk.departure ? [risk.departure] : []), ...(risk.isHighAccess && risk.flags.length > 0 ? [t("highAccess")] : [])]} />
          <DecisionLines lines={[account.departure?.hrActive && t("personHrActive")]} />
          {account.mfa === false ? <DecisionFlags reasons={[t("noMfa")]} /> : <DecisionLines lines={[mfa]} />}
          {risk.isIdle ? <DecisionFlags reasons={risk.flags.slice(-1)} /> : <DecisionLines lines={[unknown("activity") ?? lastUse]} />}
          <DecisionLines lines={[account.decidedBy && t("secondDecision", { person: personFact(account.decidedBy) }), unknown("role"), account.own && t(account.serviceAccount ? "ownService" : "own"), account.own && ownDecider]} />
        </>
      ) : (
        <>
          <DecisionFlags reasons={[...(risk.isHighAccess && risk.flags.length > 0 ? [t("highAccess")] : []), ...risk.flags]} />
          <DecisionLines lines={[
            account.departure?.hrActive && t("personHrActive"),
            ...missing.map(({ text }) => text),
            !risk.isIdle && lastUse,
          ]} />
        </>
      )}
      end={end}
      choices={isUndecided && isOpenReview ? (likelyKept ? "last" : "even") : undefined}
      details={onOpen ? undefined : (
        <TightStack>
          <InlineFacts items={[
            !isDone && !isPending && account.decidedAt && <>{t("kept")} <DateText value={account.decidedAt} /></>,
            account.decidedBy && t("decidedByPerson", { person: personFact(account.decidedBy) }),
            recorder && t("recordedByPerson", { person: personFact(recorder) }),
            isDone && risk.isHighAccess && t("highAccess"),
            account.lastActivity && <>{lastActivityLabel(account)} <DateText value={account.lastActivity} withTime /></>,
            account.mfa != null && (account.mfa ? t("enabledMfa") : t("disabledMfa")),
            ...risk.missing.map(({ text }) => text),
            system && !account.isMember && t("noMember"),
          ]} />
          <EarlierDecisions account={account} />
        </TightStack>
      )}
    />
  );
}
