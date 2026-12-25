import { inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import type { SelectedPolicy } from "./assurance";
import { policyVersionSelectionKey, type TargetDispositionSummary } from "./helpers";
import { PinnedPages } from "./PinnedPages";

/** Policy versions pinned to the engagement: in force on its as-of date, or during its period. */
export default function PinnedPolicies({
  items,
  headingLevel = 2,
  dispositions,
  activePolicy,
  onInspect,
}: {
  items: readonly SelectedPolicy[];
  headingLevel?: 2 | 3;
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  activePolicy?: { policyId: string; revision: number } | null;
  onInspect?: (policy: SelectedPolicy) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <Region
      title={auditT("policiesValue")}
      meta={inlineCount(items.length)}
      headingId="pinned-policies-heading"
      level={headingLevel}
    >
      <PinnedPages items={items} label={auditT("pinnedPolicyVersions")} activeIndex={items.findIndex((policy) => policy.policyId === activePolicy?.policyId && policy.revision === activePolicy.revision)}>
        {(shown) => (
          <Rows aria-label={auditT("pinnedPolicyVersions")}>
            {shown.map((policy) => {
              const key = policyVersionSelectionKey(policy);
              const disposition = dispositions?.get(key);
              const selected = Boolean(
                activePolicy
                && activePolicy.policyId === policy.policyId
                && activePolicy.revision === policy.revision,
              );
              const versionText = auditT("versionRevisionInForceFromEffectiveFromDate", { revision: inlineCount(policy.revision), effectiveFrom: formatDate(policy.effectiveFrom), date: policy.supersededOn ? ` – ${formatDate(policy.supersededOn)}` : "" });
              const exceptions = policy.exceptionCount
                ? auditT("policyExceptions.count", { count: policy.exceptionCount, value: inlineCount(policy.exceptionCount) })
                : undefined;
              const metaTitle = [
                versionText,
                policy.approval ? auditT("approvedByDisplayName", { displayName: policy.approval.reviewedBy.displayName }) : null,
                policy.frozen ? auditT("frozen") : (policy.supersededOn === null ? auditT("current") : null),
                exceptions,
              ].filter(Boolean).join(" · ");
              return (
                <ListRow
                  key={`${policy.policyId}:${policy.revision}`}
                  title={policy.title}
                  status={disposition ? (
                    <DispositionText
                      disposition={disposition.disposition}
                      reviewer={disposition.reviewerName}
                    />
                  ) : undefined}
                  meta={(
                    <InlineFacts
                      items={[
                        <>{auditT("versionEffectiveFrom", { version: inlineCount(policy.revision) })} <DateText value={policy.effectiveFrom} />
                          {policy.supersededOn ? <> – <DateText value={policy.supersededOn} /></> : null}
                        </>,
                        policy.approval ? auditT("approvedByDisplayName", { displayName: policy.approval.reviewedBy.displayName }) : undefined,
                        policy.frozen ? auditT("frozen") : (policy.supersededOn === null ? auditT("current") : undefined),
                        exceptions,
                      ]}
                    />
                  )}
                  metaTitle={metaTitle}
                  onActivate={onInspect ? () => onInspect(policy) : undefined}
                  activateLabel={onInspect ? auditT("inspectTitleVersionRevision", { title: policy.title, revision: inlineCount(policy.revision) }) : undefined}
                  isCurrent={selected}
                />
              );
            })}
          </Rows>
        )}
      </PinnedPages>
    </Region>
  );
}
