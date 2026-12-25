import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { formatDate } from "../ui/format";
import { InlineFacts, MachineText } from "../ui/layout";
import { Actions } from "../ui/layout/Actions";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import type { GroupTone } from "../ui/layout/GroupMark";
import { ProofRow } from "../ui/layout/ProofRows";
import { CONNECTOR_HEALTH_FORMS, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { accountName, unreadReason } from "./accounts";
import type { AwsAccount } from "./transport";

/** How many accounts show before the rest is one press away; the ones no run could read come first. */
const ACCOUNTS_PREVIEW = 5;

const TONES: Partial<Record<ConnectionHealthState, GroupTone>> = { failing: "danger", degraded: "attention", verified: "good" };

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

/** The AWS accounts this workspace reads, each with whether the last run could read it. */
export default function AccountsRegion({ accounts, disconnected, busy, onAdd, onFind, onEdit, onVerify, onRemove }: {
  accounts: readonly AwsAccount[];
  disconnected: boolean;
  busy: boolean;
  onAdd: () => void;
  onFind: () => void;
  onEdit: (account: AwsAccount) => void;
  onVerify: (account: AwsAccount) => void;
  onRemove: (account: AwsAccount) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const rows = [...accounts].sort((a, b) => urgency(a) - urgency(b));
  return (
    <DecisionGroup
      title={t("providers.aws.accounts.title")}
      count={rows.length}
      preview={ACCOUNTS_PREVIEW}
      action={disconnected ? undefined : (
        <Actions>
          <Button label={t("providers.aws.accounts.find.title")} variant="secondary" onClick={onFind} />
          <Button label={t("providers.aws.accounts.add")} variant="secondary" onClick={onAdd} />
        </Actions>
      )}
    >
      {rows.map((account) => {
        const state = health(account, disconnected);
        const unread = account.latestRun?.unreadRegions ?? [];
        const why = disconnected ? null
          : unreadReason(account)
            ?? (unread.length > 0 ? `${t("providers.aws.notRead")} ${unread.join(", ")}`
              : state === "degraded" ? t("providers.aws.accounts.partly") : null);
        return (
          <ProofRow
            key={account.accountId}
            tone={TONES[state] ?? "idle"}
            title={accountName(account)}
            detail={(
              <InlineFacts
                items={[
                  why,
                  account.name && <MachineText key="id" type="inherit" color="inherit">{account.accountId}</MachineText>,
                  account.latestRun && !account.latestRun.failure && t("providers.aws.accounts.lastReadOn", { date: formatDate(account.latestRun.finishedAt) }),
                  account.regions.length > 0 ? account.regions.join(", ") : t("providers.aws.everyRegionEnabledForTheAccount"),
                ]}
              />
            )}
            // A role changed in AWS is checked again from here, before the next run.
            action={state === "failing" ? { label: t("providers.common.verifyConnection"), isDisabled: busy, onClick: () => onVerify(account) } : undefined}
            state={CONNECTOR_HEALTH_FORMS[state].label}
            menu={(
              <MoreMenu
                label={t("providers.common.actionsFor", { v0: accountName(account) })}
                items={[
                  ...(state === "failing" ? [] : [{ label: t("providers.common.verifyConnection"), isDisabled: busy || disconnected, onClick: () => onVerify(account) }]),
                  // The connection's own account is changed in the AWS settings only.
                  ...(account.addedAt ? [{
                    label: t("providers.aws.accounts.edit"),
                    isDisabled: busy || disconnected,
                    onClick: () => onEdit(account),
                  }, {
                    label: t("providers.aws.accounts.remove"),
                    variant: "destructive" as const,
                    isDisabled: busy,
                    onClick: () => onRemove(account),
                  }] : []),
                ]}
              />
            )}
          />
        );
      })}
    </DecisionGroup>
  );
}
