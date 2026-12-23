import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { Region } from "../ui/Region";
import { isHttpsLink } from "./catalog";
import { BREACH_SOURCE, BREACH_SOURCE_NAME } from "./constants";
import type { VendorSignalChange, VendorSignalDomain } from "./publicSignals";

/** Changes that no longer wait for anyone, shown before the reader asks for the rest. */
const PAST_SHOWN = 3;

/**
 * What changed between two reads of a vendor's public signals: the changes nobody has seen yet first, each with its
 * date and the public address it was read from.
 */
export function SignalChanges({ changes, domains, isMarking, onSeen }: {
  changes: readonly VendorSignalChange[];
  domains: readonly VendorSignalDomain[];
  isMarking: boolean;
  onSeen: (ids: readonly string[]) => void;
}) {
  const { t } = useTranslation("vendors");
  const [showsAll, setShowsAll] = useState(false);
  const open = changes.filter((change) => change.open);
  const past = changes.filter((change) => !change.open);
  const shown = [...open, ...(showsAll ? past : past.slice(0, PAST_SHOWN))];
  // The first read only sets what later ones are compared with, so nothing is said of the time before it.
  const since = domains.flatMap((domain) => domain.comparedSince ?? []).sort().at(-1);
  return (
    <Region
      title={t("signalChanges.title")}
      meta={open.length > 0
        ? <Text type="supporting" color="secondary" hasTabularNumbers>{t("signalChanges.new", { count: open.length, value: formatCount(open.length) })}</Text>
        : undefined}
      actions={open.length > 0
        ? <Button label={t("signalChanges.markSeen")} variant="secondary" isLoading={isMarking}
          onClick={() => onSeen(open.map((change) => change.id))} />
        : undefined}
    >
      {shown.length > 0 ? (
        <Rows aria-label={t("signalChanges.title")}>
          {shown.map((change) => <ChangeRow key={change.id} change={change} />)}
        </Rows>
      ) : (
        <Text color="secondary">
          {since ? <>{t("signalChanges.noneSince")} <DateText value={since} /></> : t("signalChanges.notCompared")}
        </Text>
      )}
      {shown.length < changes.length && (
        <Button label={t("signalChanges.showAll", { value: formatCount(changes.length) })} variant="ghost"
          onClick={() => setShowsAll(true)} />
      )}
    </Region>
  );
}

function ChangeRow({ change }: { change: VendorSignalChange }) {
  const { t } = useTranslation("vendors");
  const { t: tVetting } = useTranslation("vendor-vetting");
  const title = t(`signalChanges.kind.${change.kind}`);
  return (
    <ListRow
      wrapMeta
      title={change.title ? t("signalChanges.named", { title: change.title, change: title }) : title}
      meta={(
        <InlineFacts items={[
          // Any other source is an address on the domain, which names it.
          (change.kind === "breach_listed" || !change.sourceUrl) && change.domain,
          change.occurredOn && <>{t(change.kind === "breach_listed" ? "signalChanges.breachOn" : "signalChanges.expiredOn")} <DateText value={change.occurredOn} /></>,
          change.accounts !== null && tVetting("breachAccounts", { count: change.accounts, number: formatCount(change.accounts) }),
          <>{tVetting("source")} <ChangeSource change={change} /></>,
          <>{t("signalChanges.found")} <DateText value={change.foundAt} withTime /></>,
          change.endedAt && <>{t("signalChanges.ended")} <DateText value={change.endedAt} /></>,
          change.seenAt && change.seenBy && <>{t("signalChanges.seenBy")} {personInSentence(change.seenBy)}, <DateText value={change.seenAt} /></>,
        ]} />
      )}
    />
  );
}

function ChangeSource({ change }: { change: VendorSignalChange }) {
  const { t } = useTranslation("vendors");
  if (change.kind === "breach_listed") {
    return <TextLink type="supporting" href={BREACH_SOURCE} isExternalLink>{BREACH_SOURCE_NAME}</TextLink>;
  }
  if (!change.sourceUrl) return t("signalChanges.publicDns");
  if (!isHttpsLink(change.sourceUrl)) return change.sourceUrl;
  return (
    <TextLink type="supporting" href={change.sourceUrl} isExternalLink>
      {change.sourceUrl.replace(/^https:\/\//, "").replace(/\/$/, "")}
    </TextLink>
  );
}
