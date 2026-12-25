import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { systemName } from "../access-reviews/accountText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import type { DataSubjectRequestDetail } from "./types";

/** The accounts an erasure left in place, because somebody else has the same email address. A person decides about them. */
export function DsrKeptAccounts({ accounts }: { accounts: DataSubjectRequestDetail["erasureKeptAccounts"] }) {
  const { t } = useTranslation("privacy");
  if (accounts.length === 0) return null;
  return (
    <TightStack>
      <Heading level={3}>{t("dsr.keptAccounts")}</Heading>
      <Text color="secondary">{t("dsr.keptAccountsHint")}</Text>
      <Rows aria-label={t("dsr.keptAccounts")}>
        {accounts.map(({ id, provider, account, isListed }) => (
          <ListItem
            key={id}
            align="first-line"
            label={<Mark kind="connector" id={provider} inline lazy>{systemName(provider)}</Mark>}
            description={(
              <InlineFacts items={[<bdi key="account">{account}</bdi>, t(isListed ? "dsr.keptListed" : "dsr.keptClosed")]} />
            )}
          />
        ))}
      </Rows>
    </TightStack>
  );
}
