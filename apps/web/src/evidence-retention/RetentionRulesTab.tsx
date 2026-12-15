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

function UpdatedBy({ person, access }: { person: NonNullable<RetentionRuleSummary["updatedBy"]>; access: WorkspaceAccess }) {
  return <Person person={person} markers={person.id === access.memberId ? "You" : undefined} size="supporting" inline />;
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
              status={<Text>{rule.retentionDays === null ? KEPT_INDEFINITELY : formatRetentionDays(rule.retentionDays)}</Text>}
              body={(
                <>
                  <Text color="secondary">{EVIDENCE_CLASS_DESCRIPTIONS[rule.evidenceClass]}</Text>
                  <InlineFacts
                    items={[
                      recordCountText(rule.recordCount),
                      rule.nextDueAt ? <>Next due <DateText value={rule.nextDueAt} /></> : false,
                      rule.updatedAt ? (
                        <>
                          Updated <DateText value={rule.updatedAt} withTime />
                          {rule.updatedBy && <> by <UpdatedBy person={rule.updatedBy} access={access} /></>}
                        </>
                      ) : rule.updatedBy ? (
                        <UpdatedBy key="updatedBy" person={rule.updatedBy} access={access} />
                      ) : false,
                    ]}
                  />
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
