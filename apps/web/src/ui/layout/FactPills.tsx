import { Icon } from "@astryxdesign/core/Icon";
import { useId, useState, type ReactElement, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../format";
import "./fact-pills.css";

type Fact = ReactElement<{ label: string; children?: ReactNode }>;

/** One fact alone never hides behind "1 more": the control would take the room of the fact itself. */
const MIN_FOLDED_FACTS = 2;

/**
 * A record's facts under its title, where they have no room beside the content: the state, the facts named by `labels`
 * and "N more", which opens the others in place as label and value pairs. A person who owns the record needs no visible
 * word for it; every other fact, and an owner nobody has taken, says what it is.
 */
export function FactPills({ facts, labels: named, status, keepsFirst = false, "aria-label": ariaLabel }: {
  facts: readonly ReactElement[];
  labels: readonly string[];
  status?: ReactNode;
  /** The first fact stands before the named ones, whatever its label: the account a connection reads. */
  keepsFirst?: boolean;
  "aria-label"?: string;
}) {
  const { t } = useTranslation(["shell-home", "security-operations"]);
  const [isOpen, setIsOpen] = useState(false);
  const restId = useId();
  const all = facts as readonly Fact[];
  const first = keepsFirst && all[0] && !named.includes(all[0].props.label) ? [all[0].props.label] : [];
  const labels = [...first, ...named];
  const others = all.filter((fact) => !labels.includes(fact.props.label));
  const folded = others.length < MIN_FOLDED_FACTS ? [] : others;
  // In the order of `labels`, so a kind of record always reads the same way: who, then when.
  const lead = labels.flatMap((label) => all.filter((fact) => fact.props.label === label));
  const shown = folded.length > 0 ? lead : [...lead, ...others];
  const ownerLabel = t("security-operations:common.owner");
  if (!status && all.length === 0) return null;
  return (
    <section className="oc-fact-pills" aria-label={ariaLabel ?? t("shell.properties")}>
      <div className="oc-fact-pills-row">
        <dl className="oc-lead-facts">
          {status && <div data-fact="status"><dt>{t("notifications.status")}</dt><dd>{status}</dd></div>}
          {shown.map((fact) => (
            <div key={fact.key} data-fact={fact.props.label === ownerLabel ? "owner" : undefined}>
              <dt>{fact.props.label}</dt>
              <dd>{fact.props.children}</dd>
            </div>
          ))}
        </dl>
        {folded.length > 0 && (
          <button type="button" className="oc-fact-pills-more" aria-expanded={isOpen} aria-controls={restId} onClick={() => setIsOpen(!isOpen)}>
            {t("moreTabs", { value: formatCount(folded.length) })}
            <Icon icon="chevronDown" size="sm" />
          </button>
        )}
      </div>
      {folded.length > 0 && (
        <dl id={restId} className="oc-fact-pills-rest" hidden={!isOpen}>
          {isOpen && folded.map((fact) => <div key={fact.key}><dt>{fact.props.label}</dt><dd>{fact.props.children}</dd></div>)}
        </dl>
      )}
    </section>
  );
}
