import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useId, useRef, useState } from "react";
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
 * date and the public address it was read from. While nothing has changed, one line says so.
 */
export function SignalChanges({ changes, domains, isMarking, onSeen }: {
  changes: readonly VendorSignalChange[];
  domains: readonly VendorSignalDomain[];
  isMarking: boolean;
  onSeen: (ids: readonly string[], done: () => void) => void;
}) {
  const { t } = useTranslation("vendors");
  const [showsAll, setShowsAll] = useState(false);
  const open = changes.filter((change) => change.open);
  const past = changes.filter((change) => !change.open);
  const shown = [...open, ...(showsAll ? past : past.slice(0, PAST_SHOWN))];
  // A signal's first read only sets what later ones are compared with, so nothing is said of the time before it, nor of
  // the time after the last read.
  const since = domains.every((domain) => domain.comparedSince)
    ? domains.flatMap((domain) => domain.comparedSince ?? []).sort().at(-1) : undefined;
  const lastRead = domains.flatMap((domain) => domain.signals?.readAt ?? []).sort().at(0);
  const headingId = useId();
  // The button that was pressed goes away, so its focus moves to the region's heading, once the heading row that is
  // drawn without the button stands.
  const isHeadingNext = useRef(false);
  const focusHeading = () => { isHeadingNext.current = true; };
  useEffect(() => {
    if (!isHeadingNext.current) return;
    isHeadingNext.current = false;
    document.getElementById(headingId)?.focus();
  });
  const gaps = [
    domains.some(hasUnread) && t("signalChanges.someUnread"),
    ...domains.filter((domain) => domain.securityTxtNotCompared)
      .map(({ domain }) => t("signalChanges.securityTxtNotCompared", { domain })),
    ...[...new Set(domains.flatMap((domain) => domain.pagesUnread))]
      .map((page) => <Fragment key={page}>{t("signalChanges.pageUnread")} <SourceAddress url={page} /></Fragment>),
  ];
  if (shown.length === 0) {
    return (
      <InlineFacts items={[
        since ? <>{t("signalChanges.noneSince")} <DateText value={since} /></> : t("signalChanges.notCompared"),
        since && lastRead && <>{t("signalChanges.lastRead")} <DateText value={lastRead} /></>,
        ...gaps,
      ]} />
    );
  }
  return (
    <Region
      title={t("signalChanges.title")}
      headingId={headingId}
      isFocusTarget
      meta={open.length > 0
        ? <Text type="supporting" color="secondary" hasTabularNumbers>{t("signalChanges.new", { count: open.length, value: formatCount(open.length) })}</Text>
        : undefined}
      actions={open.length > 0
        ? <Button label={t("signalChanges.markSeen")} variant="secondary" isLoading={isMarking}
          onClick={() => onSeen(open.map((change) => change.id), focusHeading)} />
        : undefined}
    >
      <Rows aria-label={t("signalChanges.title")}>
        {shown.map((change) => <ChangeRow key={change.id} change={change} />)}
      </Rows>
      <InlineFacts items={gaps} />
      {shown.length < changes.length && (
        <Button label={t("signalChanges.showAll", { value: formatCount(changes.length) })} variant="ghost"
          onClick={() => { setShowsAll(true); focusHeading(); }} />
      )}
    </Region>
  );
}

/** Whether the last read left a signal unknown. The server dates breach notices only when it kept older ones. */
function hasUnread({ signals }: VendorSignalDomain): boolean {
  return !!signals && (signals.website == null || signals.breaches == null || signals.breachesReadAt != null
    || !!signals.breachesUnreadable
    || signals.tls.state === "unknown" || signals.securityTxt.state === "unknown"
    || signals.email.checks.some((check) => check.outcome === "insufficient_evidence"));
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
  return <SourceAddress url={change.sourceUrl} />;
}

/** A public address without its scheme, as a link when it can be opened. */
function SourceAddress({ url }: { url: string }) {
  if (!isHttpsLink(url)) return url;
  return (
    <TextLink type="supporting" href={url} isExternalLink>
      {url.replace(/^https:\/\//, "").replace(/\/$/, "")}
    </TextLink>
  );
}
