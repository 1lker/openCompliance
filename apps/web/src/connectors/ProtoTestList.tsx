// PROTOTYPE, not for merge: four readability directions for a connector's test list.
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { scopeReason, testEntryResult, testHref } from "../test-catalog/display";
import type { TestCatalogEntry } from "../test-catalog/transport";
import { DateText, RelativeTime } from "../ui/DateText";
import { RowSection, RowSections } from "../ui/layout";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import "../ui/proto-readability.css";
import { latestCheckedAt } from "./exampleConnector";

export type ProtoVariant = "a" | "b" | "c" | "d";

export function protoVariant(key: string): string | null {
  try { return window.localStorage.getItem(key); } catch { return null; }
}

/** "CrowdStrike Falcon sensor coverage…" on CrowdStrike Falcon's own page reads "Sensor coverage…". */
export function shortTitle(title: string, provider: string) {
  const names = [provider, provider.split(" ")[0] ?? provider];
  for (const name of names) {
    if (title.toLowerCase().startsWith(`${name.toLowerCase()} `) && title.length > name.length + 4) {
      const rest = title.slice(name.length + 1);
      return rest.charAt(0).toUpperCase() + rest.slice(1);
    }
  }
  return title;
}

const ORDER: readonly CheckResult[] = ["failed", "insufficient_evidence", "not_run", "not_applicable", "passed"];

function resultOf(entry: TestCatalogEntry): CheckResult {
  return testEntryResult(entry) ?? "not_run";
}

function reasonOf(entry: TestCatalogEntry) {
  const result = resultOf(entry);
  const scope = entry.scopes.find((item) => item.result === result);
  return scope && result === "insufficient_evidence" ? scopeReason(scope, entry.ruleId) : undefined;
}

function LeadIcon({ result }: { result: CheckResult }) {
  if (result === "failed") return <Icon icon="error" size="sm" color="error" />;
  if (result === "insufficient_evidence") return <Icon icon="warning" size="sm" color="warning" />;
  if (result === "passed") return <Icon icon="check" size="sm" color="success" />;
  return <Icon icon="oc:notRun" size="sm" color="secondary" />;
}

function Ago({ entry }: { entry: TestCatalogEntry }) {
  const at = latestCheckedAt([entry]);
  return (
    <Text type="supporting" color="secondary">
      {at ? <RelativeTime value={at} isCompact /> : "No run yet"}
    </Text>
  );
}

type Groups = { key: string; label: string; entries: TestCatalogEntry[]; isOpen: boolean }[];

export function ProtoTestList({ variant, entries, provider, groups }: {
  variant: ProtoVariant;
  entries: readonly TestCatalogEntry[];
  provider: string;
  groups: Groups;
}) {
  const latest = latestCheckedAt(entries);
  const row = (entry: TestCatalogEntry) => {
    const result = resultOf(entry);
    const title = shortTitle(entry.title, provider);
    const chip = <CheckResultBadge result={result} size="supporting" />;
    if (variant === "a") {
      return (
        <li key={entry.ruleId} className="ocp-row ocp-row-a">
          <a className="ocp-link" href={testHref(entry.ruleId)}>
            <span className="ocp-chip-col">{chip}</span>
            <span className="ocp-title">{title}</span>
            <span className="ocp-time"><Ago entry={entry} /></span>
          </a>
        </li>
      );
    }
    if (variant === "c") {
      const reason = reasonOf(entry);
      return (
        <li key={entry.ruleId} className="ocp-row ocp-row-c">
          <a className="ocp-link" href={testHref(entry.ruleId)}>
            <span className="ocp-title">{title}</span>
            <span className="ocp-sub">
              {chip}
              {reason && <Text type="supporting" color="secondary">{reason}</Text>}
              <Text type="supporting" color="secondary">·</Text>
              <Ago entry={entry} />
            </span>
          </a>
        </li>
      );
    }
    // d: the result as a leading icon, the chip only where something needs attention, no time per row.
    const at = latestCheckedAt([entry]);
    const stale = at && latest ? Date.parse(latest) - Date.parse(at) > 24 * 3600 * 1000 : false;
    return (
      <li key={entry.ruleId} className="ocp-row ocp-row-d">
        <a className="ocp-link" href={testHref(entry.ruleId)}>
          <span className="ocp-lead"><LeadIcon result={result} /></span>
          <span className="ocp-title">{title}</span>
          {stale && at && <span className="ocp-time"><Text type="supporting" color="secondary">Checked <DateText value={at} /></Text></span>}
          {result !== "passed" && <span className="ocp-chip-end">{chip}</span>}
        </a>
      </li>
    );
  };

  if (variant === "b") {
    const sorted = [...entries].sort((x, y) => ORDER.indexOf(resultOf(x)) - ORDER.indexOf(resultOf(y)));
    return (
      <table className="ocp-table">
        <thead>
          <tr>
            <th scope="col">Test</th>
            <th scope="col">Result</th>
            <th scope="col" className="ocp-cell-time">Checked</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((entry) => (
            <tr key={entry.ruleId}>
              <td><a className="ocp-table-link" href={testHref(entry.ruleId)}>{shortTitle(entry.title, provider)}</a></td>
              <td className="ocp-cell-result"><CheckResultBadge result={resultOf(entry)} size="supporting" /></td>
              <td className="ocp-cell-time"><Ago entry={entry} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    );
  }

  return (
    <>
      {variant === "d" && latest && (
        <Text type="supporting" color="secondary">
          Every test below was checked in the latest run, <DateText value={latest} withTime /> (<RelativeTime value={latest} isCompact />)
        </Text>
      )}
      <RowSections>
        {groups.map((group) => (
          <RowSection key={group.key} label={group.label} count={group.entries.length} defaultIsOpen={group.isOpen}>
            <ul className="ocp-list" aria-label={group.label}>
              {group.entries.map(row)}
            </ul>
          </RowSection>
        ))}
      </RowSections>
    </>
  );
}

export const PROTO_RESULT_LABEL = CHECK_RESULT_FORMS;
