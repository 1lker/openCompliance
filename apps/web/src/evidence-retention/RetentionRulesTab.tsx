import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, ListRow, Rows } from "../ui/layout";
import { Person } from "../ui/Person";
import { canConfigureEvidenceClass } from "./classScope";
import {
  EVIDENCE_CLASS_DESCRIPTIONS,
  EVIDENCE_CLASS_LABELS,
  formatRetentionDays,
  KEPT_INDEFINITELY,
  type RetentionOverviewResponse,
  type RetentionRuleSummary,
} from "./types";

function recordCountText(count: number): string {
  return `${count.toLocaleString()} ${count === 1 ? "record" : "records"}`;
}

export function RetentionRulesTab({
  access,
  overview,
  isFetching,
  onConfigure,
}: {
  access: WorkspaceAccess;
  overview: RetentionOverviewResponse;
  isFetching: boolean;
  onConfigure: (rule: RetentionRuleSummary) => void;
}) {
  const lastRun = overview.lastRun;

  return (
    <ContentStack aria-busy={isFetching}>
      <InlineFacts
        items={lastRun
          ? [
            <>Last retention run: <DateText value={lastRun.completedAt} withTime /></>,
            `${lastRun.deletedCount.toLocaleString()} deleted`,
            `${lastRun.heldCount.toLocaleString()} held`,
          ]
          : ["Last retention run: Never"]}
      />
      <Rows aria-label="Retention rules by evidence class">
        {overview.rules.map((rule) => {
          const label = EVIDENCE_CLASS_LABELS[rule.evidenceClass];
          const canConfigure = canConfigureEvidenceClass(access, overview.canConfigureRetention, rule.evidenceClass);
          return (
            <ListRow
              key={rule.evidenceClass}
              title={label}
              body={(
                <>
                  <InlineFacts
                    items={[
                      rule.retentionDays === null ? KEPT_INDEFINITELY : formatRetentionDays(rule.retentionDays),
                      recordCountText(rule.recordCount),
                      rule.nextDueAt ? <>Next due <DateText value={rule.nextDueAt} /></> : false,
                      rule.updatedAt ? <>Updated <DateText value={rule.updatedAt} withTime /></> : false,
                      rule.updatedBy ? (
                        <Person
                          key="updatedBy"
                          person={rule.updatedBy}
                          markers={rule.updatedBy.id === access.memberId ? "You" : undefined}
                          size="supporting"
                          inline
                        />
                      ) : false,
                    ]}
                  />
                  <Text color="secondary">{EVIDENCE_CLASS_DESCRIPTIONS[rule.evidenceClass]}</Text>
                </>
              )}
              onActivate={canConfigure ? () => onConfigure(rule) : undefined}
              activateLabel={canConfigure ? `Configure ${label}` : undefined}
            />
          );
        })}
      </Rows>
    </ContentStack>
  );
}
