import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import type { SelectedPolicy } from "./assurance";
import { policyVersionSelectionKey, type TargetDispositionSummary } from "./helpers";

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
  return (
    <Region
      title={`Policies (${items.length})`}
      headingId="pinned-policies-heading"
      level={headingLevel}
    >
      <Rows aria-label="Pinned policy versions">
        {items.map((policy) => {
          const key = policyVersionSelectionKey(policy);
          const disposition = dispositions?.get(key);
          const selected = Boolean(
            activePolicy
            && activePolicy.policyId === policy.policyId
            && activePolicy.revision === policy.revision,
          );
          const versionText = `Version ${policy.revision}, in force from ${formatDate(policy.effectiveFrom)}${policy.supersededOn ? ` – ${formatDate(policy.supersededOn)}` : ""}`;
          const metaTitle = [
            versionText,
            policy.approval ? `Approved by ${policy.approval.reviewedBy.displayName}` : null,
            policy.frozen ? "Frozen" : (policy.supersededOn === null ? "Current" : null),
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
                    <>
                      Version {policy.revision}, in force from <DateText value={policy.effectiveFrom} />
                      {policy.supersededOn ? <> – <DateText value={policy.supersededOn} /></> : null}
                    </>,
                    policy.approval ? `Approved by ${policy.approval.reviewedBy.displayName}` : undefined,
                    policy.frozen ? "Frozen" : (policy.supersededOn === null ? "Current" : undefined),
                  ]}
                />
              )}
              metaTitle={metaTitle}
              onActivate={onInspect ? () => onInspect(policy) : undefined}
              activateLabel={onInspect ? `Inspect ${policy.title}, version ${policy.revision}` : undefined}
              isCurrent={selected}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
