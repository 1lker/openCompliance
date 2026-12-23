import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, ItemLines, MachineText, Region, RegisterTable, RowHoverActions } from "../ui/layout";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { WrittenText } from "../ui/WrittenText";
import { accountName, unreadReason } from "./accounts";
import type { AwsAccount } from "./transport";

/** Space for the row menu. */
const ACTIONS_COLUMN_WIDTH = 56;

function health(account: AwsAccount, disconnected: boolean): ConnectionHealthState {
  if (disconnected) return "not_configured";
  if (!account.latestRun) return "configured";
  if (account.latestRun.failure) return "failing";
  return account.latestRun.complete ? "verified" : "degraded";
}

/** An account no run could read, then one read in part, then the rest. */
function urgency(account: AwsAccount): number {
  if (account.latestRun?.failure) return 0;
  return account.latestRun && !account.latestRun.complete ? 1 : 2;
}

function AccountState({ account, disconnected }: { account: AwsAccount; disconnected: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const state = health(account, disconnected);
  const regions = account.latestRun?.unreadRegions ?? [];
  const partly = regions.length > 0
    ? `${t("providers.aws.notRead")} ${regions.join(", ")}`
    : t("providers.aws.accounts.partly");
  return (
    <ConnectorHealthText
      state={state}
      reason={state === "failing" ? unreadReason(account) : state === "degraded" ? partly : undefined}
    />
  );
}

/** Every AWS account the workspace reads, with the state of its own last read (DESIGN.md pattern 18). */
export default function AccountsRegion({ accounts, disconnected, busy, onAdd, onVerify, onRemove }: {
  accounts: readonly AwsAccount[];
  disconnected: boolean;
  busy: boolean;
  onAdd: () => void;
  onVerify: (account: AwsAccount) => void;
  onRemove: (account: AwsAccount) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  // What needs attention comes first; the sort keeps the server's order otherwise.
  const rows = [...accounts].sort((a, b) => urgency(a) - urgency(b));
  const menu = (account: AwsAccount) => (
    <RowHoverActions isBusy={busy}>
      <MoreMenu
        alignment="end"
        label={t("providers.common.actionsFor", { v0: accountName(account) })}
        items={[
          {
            label: t("providers.common.verifyConnection"),
            isDisabled: busy || disconnected,
            onClick: () => onVerify(account),
          },
          // The connection's own account is changed in the AWS settings only.
          ...(account.addedAt
            ? [{
              label: t("providers.aws.accounts.remove"),
              variant: "destructive" as const,
              isDisabled: busy,
              onClick: () => onRemove(account),
            }]
            : []),
        ]}
      />
    </RowHoverActions>
  );
  const lastRead = (account: AwsAccount) => account.latestRun && <DateText value={account.latestRun.finishedAt} withTime />;
  const identity = (account: AwsAccount, stacked: boolean) => (
    <ItemLines lead={<WrittenText weight="medium"><bdi>{accountName(account)}</bdi></WrittenText>}>
      <InlineFacts
        items={[
          account.name && <MachineText key="id" type="supporting" color="secondary">{account.accountId}</MachineText>,
          account.regions.length > 0 ? account.regions.join(", ") : t("providers.aws.everyRegionEnabledForTheAccount"),
          stacked && lastRead(account),
        ]}
      />
      {stacked && <AccountState account={account} disconnected={disconnected} />}
    </ItemLines>
  );
  const columns: TableColumn<AwsAccount>[] = [
    {
      key: "account", header: t("providers.common.account"), width: proportional(2, { minWidth: 0 }),
      renderCell: (account) => identity(account, false),
    },
    {
      key: "status", header: t("providers.aws.accounts.status"), width: proportional(1.4, { minWidth: 0 }),
      renderCell: (account) => <AccountState account={account} disconnected={disconnected} />,
    },
    {
      key: "lastRead", header: t("providers.aws.accounts.lastRead"), width: proportional(1, { minWidth: 0 }),
      renderCell: lastRead,
    },
    {
      key: "actions", header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(ACTIONS_COLUMN_WIDTH), align: "end", renderCell: menu,
    },
  ];
  const narrowColumns: TableColumn<AwsAccount>[] = [{
    key: "account",
    header: t("providers.common.account"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => (
      <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
        {identity(account, true)}
        {menu(account)}
      </InlineRow>
    ),
  }];
  return (
    <Region
      title={t("providers.aws.accounts.title")}
      actions={(
        <Button
          label={t("providers.aws.accounts.add")}
          variant="secondary"
          isDisabled={disconnected}
          onClick={onAdd}
        />
      )}
    >
      <RegisterTable
        kind="records"
        aria-label={t("providers.aws.accounts.table")}
        data={rows}
        idKey="accountId"
        verticalAlign="middle"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}
