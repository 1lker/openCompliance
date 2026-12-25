import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { systemName } from "../access-reviews/accountText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import type { DsrKeptAccount } from "./types";

/** How People > Accounts names each state. */
const STATE_KEYS = {
  open: "accountList.stateOpen",
  blocked: "accountList.blocked",
  unlisted: "accountList.unlisted",
  closed: "accountList.closed",
} as const satisfies Record<DsrKeptAccount["state"], string>;

/**
 * The accounts an erasure left in place, because somebody else has the same email address. A person decides about them.
 * Whoever may not read people records learns only that there are some.
 */
export function DsrKeptAccounts({ accounts, count }: { accounts: DsrKeptAccount[]; count: number }) {
  const { t } = useTranslation(["privacy", "people"]);
  if (count === 0) return null;
  return (
    <TightStack>
      <Heading level={3}>{t("dsr.keptAccounts")}</Heading>
      <Text color="secondary">{t(accounts.length > 0 ? "dsr.keptAccountsHint" : "dsr.keptAccountsHidden")}</Text>
      {accounts.length > 0 && (
        <Rows aria-label={t("dsr.keptAccounts")}>
          {accounts.map(({ id, provider, account, state }) => (
            <ListItem
              key={id}
              align="first-line"
              label={<Mark kind="connector" id={provider} inline lazy>{systemName(provider)}</Mark>}
              description={(
                <InlineFacts items={[<bdi key="account">{account}</bdi>, t(STATE_KEYS[state], { ns: "people" })]} />
              )}
            />
          ))}
        </Rows>
      )}
    </TightStack>
  );
}
