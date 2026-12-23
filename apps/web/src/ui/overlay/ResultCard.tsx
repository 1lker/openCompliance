import { Icon } from "@astryxdesign/core/Icon";
import { useId, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../DateText";
import { DescriptionTip } from "../DescriptionTip";
import { formatCount } from "../format";
import { CHECK_RESULT_FORMS, type CheckResult } from "../status/CheckResultBadge";
import { TextLink } from "../layout/TextLink";
import "./result-card.css";

/** Keep result actions on one baseline, with full-width targets on phones. */
export function ResultActions({ children }: { children: ReactNode }) {
  return <div className="oc-result-actions">{children}</div>;
}

/** Keep the result, the evidence behind it and its actions in one named section. */
export function ResultSection({ result, showHeading, children }: {
  result: CheckResult | null;
  showHeading?: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation("security-operations");
  const title = t("tests.latestResult");
  const headingId = useId();
  return (
    <section
      className="oc-result-card"
      data-result={result ?? undefined}
      aria-label={showHeading ? undefined : title}
      aria-labelledby={showHeading ? headingId : undefined}
    >
      {showHeading && <h2 id={headingId} className="oc-result-title">{title}</h2>}
      {children}
    </section>
  );
}

export function ResultCard({ result, word, ran, lastComplete, sentence, items, remaining, href, limitation, actions }: {
  result: CheckResult;
  /** Said in place of the result's own word, for a result that no longer counts. */
  word?: string;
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
    <ResultSection result={result}>
      <div className="oc-result-heading">
        <span className="oc-result-icon" aria-hidden="true">{icon ? <Icon icon={icon} size="sm" color="inherit" /> : "−"}</span>
        <span className="oc-result-word">{word ?? CHECK_RESULT_FORMS[result].label}</span>
        {(ran || lastComplete) && (
          <div className="oc-result-dates">
            {ran && (
              <span className="oc-result-time">
                <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <DateText value={ran} relative /> }} />
              </span>
            )}
            {lastComplete && (
              <span className="oc-result-complete">
                {ran
                  ? <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <DateText value={lastComplete} withTime /> }} />
                  // No run stands behind the result shown: it no longer counts, or a target not read yet decides it.
                  : <>{t("tests.lastCompleteRun")} · <DateText value={lastComplete} withTime /></>}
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
      <ResultActions>{actions}</ResultActions>
    </ResultSection>
  );
}

export function PeekBand({ title, children, tip, actions, headingId: id }: { title: string; headingId?: string; children: ReactNode; tip?: string; actions?: ReactNode }) {
  const generatedId = useId();
  const headingId = id ?? generatedId;
  const heading = <h3 id={headingId}>{title}{tip && <DescriptionTip title={title} description={tip} />}</h3>;
  return (
    <section className="oc-peek-band" aria-labelledby={headingId}>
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

type PeekProperty = { label: string; value: ReactNode; stacked?: boolean; status?: ReactNode };

export function PeekPropertyList({ rows, label }: { rows: PeekProperty[]; label?: string }) {
  return (
    <dl className="oc-test-properties" aria-label={label}>
      {rows.map(({ label, value, stacked, status }) => (
        <div key={label} data-stacked={stacked || undefined}>
          <dt>{label}{status}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function PeekProperties({ rows, actions, label }: { rows: PeekProperty[]; actions?: ReactNode; label?: string }) {
  const { t } = useTranslation("shell-home");
  return (
    <PeekBand title={t("shell.properties")} actions={actions}>
      <PeekPropertyList rows={rows} label={label} />
    </PeekBand>
  );
}
