import { Icon } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../DateText";
import { DescriptionTip } from "../DescriptionTip";
import { formatCount } from "../format";
import { CHECK_RESULT_FORMS, type CheckResult } from "../status/CheckResultBadge";
import { TextLink } from "../layout/TextLink";
import "./result-card.css";

export function ResultCard({ result, ran, lastComplete, sentence, items, remaining, href, limitation, actions }: {
  result: CheckResult;
  ran?: string;
  lastComplete?: string;
  sentence?: string;
  items?: string[];
  remaining: number;
  href?: string;
  limitation?: ReactNode;
  actions?: ReactNode;
}) {
  const { t } = useTranslation("security-operations");
  const icon = result === "failed" ? "close" : result === "passed" ? "check"
    : result === "insufficient_evidence" ? "oc:evidenceGap" : null;
  return (
    <section className="oc-result-card" data-result={result} aria-label={t("tests.latestResult")}>
      <div className="oc-result-heading">
        <span className="oc-result-icon" aria-hidden="true">{icon ? <Icon icon={icon} size="sm" color="inherit" /> : "−"}</span>
        <span className="oc-result-word">{CHECK_RESULT_FORMS[result].label}</span>
        {(ran || lastComplete) && (
          <div className="oc-result-dates">
            {ran && (
              <span className="oc-result-time">
                <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <DateText value={ran} relative /> }} />
              </span>
            )}
            {lastComplete && (
              <span className="oc-result-complete">
                <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <DateText value={lastComplete} withTime /> }} />
              </span>
            )}
          </div>
        )}
      </div>
      {sentence && <p className="oc-result-sentence">{sentence}</p>}
      {limitation && <div className="oc-result-limit">{limitation}</div>}
      {items && items.length > 0 && (
        <div className="oc-result-items">
          <ul>
            {items.map((label, index) => <li key={index}><bdi>{label}</bdi></li>)}
          </ul>
          {remaining > 0 && href && <TextLink href={href}>{t("tests.peekMore", { amount: formatCount(remaining) })}</TextLink>}
        </div>
      )}
      <div className="oc-result-actions">{actions}</div>
    </section>
  );
}

export function PeekBand({ title, children, tip, actions }: {
  title: string;
  children: ReactNode;
  tip?: string;
  actions?: ReactNode;
}) {
  const heading = <h3>{title}{tip && <DescriptionTip title={title} description={tip} />}</h3>;
  return (
    <section className="oc-peek-band" aria-label={title}>
      {actions ? <header>{heading}{actions}</header> : heading}
      <div>{children}</div>
    </section>
  );
}

export function PeekDetails({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="oc-peek-details">
      <h3>{title}</h3>
      {children}
    </section>
  );
}

export function PeekProperties({ rows, title }: {
  title?: string;
  rows: { label: string; value: ReactNode; stacked?: boolean; status?: ReactNode }[];
}) {
  const { t } = useTranslation("shell-home");
  return (
    <PeekBand title={title ?? t("shell.properties")}>
      <dl className="oc-test-properties">
        {rows.map(({ label, value, stacked, status }) => (
          <div key={label} data-stacked={stacked || undefined}>
            <dt>{label}{status}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </PeekBand>
  );
}
