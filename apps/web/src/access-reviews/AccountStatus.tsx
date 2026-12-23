import { useTranslation } from "react-i18next";
import { StatusMark } from "../ui/status/StatusMark";
import type { AccessReviewAccount } from "./transport";

/** Where one account stands in the newest access review of its system. */
export function AccountStatus({ account }: { account: Pick<AccessReviewAccount, "state" | "changedOn"> }) {
  const { t } = useTranslation("access-reviews");
  switch (account.state) {
    case "to_decide": return <StatusMark form="attention" label={t("toDecide")} />;
    case "kept": return <StatusMark form="plain" label={t("kept")} />;
    case "removal_open": return <StatusMark form="attention" label={t("removalOpen")} />;
    case "removed": return <StatusMark form="done" label={t("removed")} />;
    case "changed": return account.changedOn
      ? <StatusMark form="done" label={t("changed")} />
      : <StatusMark form="attention" label={t("changeRequested")} />;
  }
}
