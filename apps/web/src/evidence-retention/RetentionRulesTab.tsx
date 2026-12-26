import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, InlineRow, ListRow, Rows } from "../ui/layout";
import { Person } from "../ui/Person";
import { canConfigureEvidenceClass } from "./classScope";
import {
  formatRetentionDays,
  isKeptRecordsKind,
  type RetentionOverviewResponse,
  type RetentionSubject,
} from "./types";

function UpdatedBy({ person, access }: { person: NonNullable<RetentionSubject["updatedBy"]>; access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  return <Person person={person} markers={person.id === access.memberId ? t("retention.you") : undefined} size="supporting" inline />;
}

export function RetentionRulesTab({
  access,
  overview,
  countText,
  isFetching,
  onConfigure,
}: {
  access: WorkspaceAccess;
  overview: RetentionOverviewResponse;
  /** How many classes there are and how many have a rule. */
  countText?: string;
  isFetching: boolean;
  onConfigure: (rule: RetentionSubject) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const lastRun = overview.lastRun;

  return (
    <ContentStack aria-busy={isFetching}>
      <InlineFacts
        items={[...(lastRun
          ? [
            <Trans ns="workspace-admin" i18nKey="retention.rules.lastRun" components={{ date: <DateText value={lastRun.completedAt} withTime /> }} />,
            t("retention.rules.deleted", { value: formatNumber(lastRun.deletedCount) }),
            t("retention.rules.held", { value: formatNumber(lastRun.heldCount) }),
          ]
          : [t("retention.rules.never")]), countText]}
      />
      <Rows aria-label={t("retention.rules.classes")}>
        {[...overview.rules, overview.cookieConsents, overview.notices].map((rule) => {
          const label = t(`retention.classes.${rule.evidenceClass}`);
          const canConfigure = isKeptRecordsKind(rule.evidenceClass)
            ? overview.canConfigureRetention
            : canConfigureEvidenceClass(access, overview.canConfigureRetention, rule.evidenceClass);
          return (
            <ListRow
              key={rule.evidenceClass}
              title={label}
              status={<Text>{rule.retentionDays === null ? t("retention.kept") : formatRetentionDays(rule.retentionDays)}</Text>}
              body={(
                <>
                  <Text color="secondary">{t(`retention.classesHint.${rule.evidenceClass}`)}</Text>
                  <InlineFacts
                    items={[
                      t("retention.rules.records", { count: rule.recordCount, value: formatNumber(rule.recordCount) }),
                      rule.nextDueAt ? <Trans ns="workspace-admin" i18nKey="retention.rules.due" components={{ date: <DateText value={rule.nextDueAt} /> }} /> : false,
                      rule.updatedAt ? (
                        <Trans ns="workspace-admin" i18nKey={rule.updatedBy ? "retention.rules.updatedBy" : "retention.rules.updated"}
                          components={{
                            date: <DateText value={rule.updatedAt} withTime />,
                            by: <InlineRow as="span" wrap="nowrap" vAlign="center">{null}</InlineRow>,
                            word: <Text type="supporting" color="secondary" textWrap="nowrap">{null}</Text>,
                            person: rule.updatedBy ? <UpdatedBy person={rule.updatedBy} access={access} /> : <></>,
                          }}
                        />
                      ) : rule.updatedBy ? (
                        <UpdatedBy key="updatedBy" person={rule.updatedBy} access={access} />
                      ) : false,
                    ]}
                  />
                </>
              )}
              onActivate={canConfigure ? () => onConfigure(rule) : undefined}
              activateLabel={canConfigure ? t("retention.configure.title", { name: label }) : undefined}
            />
          );
        })}
      </Rows>
    </ContentStack>
  );
}
