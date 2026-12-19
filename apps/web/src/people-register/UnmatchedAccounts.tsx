import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { DescriptionTip } from "../ui/DescriptionTip";
import { InlineFacts, RecordPages, RegisterTable, RowSection, RowSummary, TightStack, useRowColumns } from "../ui/layout";
import { ConnectorTrainingState } from "./ConnectorTrainingState";
import type { TrainingListResult } from "./transport";

type Account = TrainingListResult["unmatched"][number];

function AccountCourses({ account }: { account: Account }) {
  const { t } = useTranslation("people");
  const wide = useRowColumns();
  const address = <bdi><BreakAtSeparators value={account.email} /></bdi>;
  const stackedCourses = !wide && account.records.length > 0;
  return (
    <TightStack>
      {stackedCourses && <Text role="heading" aria-level={3} weight="medium">{address}</Text>}
      {(account.records.length ? account.records : [null]).map((record, index) => {
        const course = record ? record.contentName : t("trainingList.noEnrolment");
        const date = record?.completedOn ? <DateText value={record.completedOn} /> : null;
        return (
          <RowSummary
            key={index}
            title={stackedCourses
              ? <Text>{course ?? t("trainingList.training")}</Text>
              : index === 0 ? <Text>{address}</Text> : null}
            status={record && <ConnectorTrainingState record={record} />}
            columns={[
              { key: "course", size: "date", content: course },
              { key: "source", size: "short", content: account.source },
              { key: "completed", size: "time", content: date },
            ]}
            meta={<InlineFacts items={[account.source, record ? date : course]} />}
          />
        );
      })}
    </TightStack>
  );
}

/** Page by account so all courses for one email stay together on every screen. */
export function UnmatchedAccounts({ unmatched, pageSize, page, onChange }: Pick<TrainingListResult, "unmatched" | "pageSize"> & {
  page: number;
  onChange: (page: number) => void;
}) {
  const { t } = useTranslation("people");
  const title = t("trainingList.unmatched");
  const current = Math.min(page, Math.ceil(unmatched.length / pageSize));
  const accounts = unmatched.slice((current - 1) * pageSize, current * pageSize)
    .map((account) => ({ ...account, id: JSON.stringify([account.source, account.email]) }));
  const columns: TableColumn<typeof accounts[number]>[] = [{
    key: "account",
    header: title,
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => <AccountCourses account={account} />,
  }];
  return (
    <RowSection label={title} count={unmatched.length}
      help={<DescriptionTip title={title} description={t("trainingList.unmatchedHint")} />}>
      <RegisterTable kind="log" aria-label={title} data={accounts} idKey="id" columns={columns} isOneColumnList
        pagination={unmatched.length > pageSize && (
          <RecordPages label={title} page={current} pageSize={pageSize} itemCount={accounts.length}
            hasMore={current * pageSize < unmatched.length} onChange={onChange} />
        )} />
    </RowSection>
  );
}
