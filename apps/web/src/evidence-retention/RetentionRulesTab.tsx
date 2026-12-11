import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, ItemLines, Region, RegisterTable, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  EVIDENCE_CLASS_DESCRIPTIONS,
  EVIDENCE_CLASS_LABELS,
  formatRetentionDays,
  type RetentionOverviewResponse,
  type RetentionRuleSummary,
} from "./types";

function RetentionPeriodCell({ days }: { days: number | null }) {
  if (days === null) return <LifecycleText kind="retention" state="not_set" />;
  return <Text hasTabularNumbers>{formatRetentionDays(days)}</Text>;
}

function LastUpdatedCell({ rule, selfMemberId }: { rule: RetentionRuleSummary; selfMemberId: string }) {
  if (!rule.updatedAt) return <Text color="secondary">Never</Text>;
  return (
    <TightStack>
      {rule.updatedBy && (
        <Person
          person={rule.updatedBy}
          markers={rule.updatedBy.id === selfMemberId ? "You" : undefined}
          size="supporting"
          inline
        />
      )}
      <Text type="supporting" color="secondary" hasTabularNumbers>
        <DateText value={rule.updatedAt} withTime />
      </Text>
    </TightStack>
  );
}

export function RetentionRulesTab({
  access,
  overview,
  isFetching,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onConfigure,
}: {
  access: WorkspaceAccess;
  overview: RetentionOverviewResponse;
  isFetching: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onConfigure: (rule: RetentionRuleSummary) => void;
}) {
  const compact = useIsCompact();
  const configuredCount = overview.rules.filter((rule) => rule.retentionDays !== null).length;

  const columns: TableColumn<RetentionRuleSummary>[] = [
    {
      key: "class",
      header: "Evidence class",
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (rule) => (
        <ItemLines
          lead={<Text weight="semibold">{EVIDENCE_CLASS_LABELS[rule.evidenceClass]}</Text>}
          supporting={compact && rule.updatedAt ? (
            <InlineFacts
              items={[
                <>Updated <DateText value={rule.updatedAt} withTime /></>,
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
          ) : undefined}
          body={<Text color="secondary">{EVIDENCE_CLASS_DESCRIPTIONS[rule.evidenceClass]}</Text>}
        />
      ),
    },
    {
      key: "period",
      header: "Retention period",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (rule) => (
        <TightStack>
          <RetentionPeriodCell days={rule.retentionDays} />
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {rule.recordCount.toLocaleString()} {rule.recordCount === 1 ? "record" : "records"}
          </Text>
        </TightStack>
      ),
    },
    {
      key: "nextDue",
      header: "Next due deletion",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (rule) => rule.nextDueAt
        ? <Text hasTabularNumbers><DateText value={rule.nextDueAt} /></Text>
        : <Text color="secondary">None scheduled</Text>,
    },
    ...(!compact
      ? [{
        key: "updated",
        header: "Last updated",
        width: proportional(1.4, { minWidth: 0 }),
        renderCell: (rule: RetentionRuleSummary) => <LastUpdatedCell rule={rule} selfMemberId={access.memberId} />,
      }]
      : []),
    ...(overview.canConfigureRetention
      ? [{
        key: "actions",
        header: "Action",
        width: compact ? pixel(136) : pixel(140),
        renderCell: (rule: RetentionRuleSummary) => (
          <Button
            label="Configure"
            variant="ghost"
            aria-label={`Configure ${EVIDENCE_CLASS_LABELS[rule.evidenceClass]}`}
            onClick={(event) => {
              event.currentTarget.focus();
              onConfigure(rule);
            }}
          />
        ),
      }]
      : []),
  ];

  const narrowColumns: TableColumn<RetentionRuleSummary>[] = [
    {
      key: "rule",
      header: "Evidence class",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (rule) => (
        <ItemLines
          lead={<Text weight="semibold">{EVIDENCE_CLASS_LABELS[rule.evidenceClass]}</Text>}
          supporting={(
            <InlineFacts
              items={[
                rule.retentionDays === null
                  ? <LifecycleText key="period" kind="retention" state="not_set" size="supporting" />
                  : (
                    <Text key="period" as="span" type="supporting" color="secondary" hasTabularNumbers>
                      {formatRetentionDays(rule.retentionDays)}
                    </Text>
                  ),
                `${rule.recordCount.toLocaleString()} ${rule.recordCount === 1 ? "record" : "records"}`,
                rule.nextDueAt ? <>Next due <DateText value={rule.nextDueAt} /></> : "None scheduled",
              ]}
            />
          )}
          body={<Text color="secondary">{EVIDENCE_CLASS_DESCRIPTIONS[rule.evidenceClass]}</Text>}
        />
      ),
    },
    ...(overview.canConfigureRetention
      ? [{
        key: "actions",
        header: "Action",
        width: pixel(136),
        renderCell: (rule: RetentionRuleSummary) => (
          <Button
            label="Configure"
            variant="ghost"
            aria-label={`Configure ${EVIDENCE_CLASS_LABELS[rule.evidenceClass]}`}
            onClick={(event) => {
              event.currentTarget.focus();
              onConfigure(rule);
            }}
          />
        ),
      }]
      : []),
  ];

  return (
    <>
      <Facts placement="page" aria-label="Evidence retention summary">
        <MetadataListItem label="Configured classes">
          <Text hasTabularNumbers>{configuredCount} of {overview.rules.length}</Text>
        </MetadataListItem>
        <MetadataListItem label="Active legal holds">
          <Text hasTabularNumbers>{overview.activeHoldCount.toLocaleString()}</Text>
        </MetadataListItem>
        <MetadataListItem label="Tombstones recorded">
          <Text hasTabularNumbers>{overview.tombstoneCount.toLocaleString()}</Text>
        </MetadataListItem>
        <MetadataListItem label="Last retention run">
          {overview.lastRun ? (
            <TightStack>
              <Text hasTabularNumbers>
                <DateText value={overview.lastRun.completedAt} withTime />
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {overview.lastRun.deletedCount.toLocaleString()} deleted · {overview.lastRun.heldCount.toLocaleString()} held
              </Text>
            </TightStack>
          ) : (
            <Text color="secondary">Never</Text>
          )}
        </MetadataListItem>
      </Facts>

      <Region
        title="Retention schedules"
        description="Configure retention periods per evidence class. Unset classes have no default period and are kept indefinitely until configured."
      >
        <RegisterTable
          kind="records"
          aria-label="Retention rules by evidence class"
          aria-busy={isFetching}
          data={overview.rules}
          idKey="evidenceClass"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={onRecentlySavedEnd}
        />
      </Region>
    </>
  );
}
