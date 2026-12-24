import { Button } from "@astryxdesign/core/Button";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { Notice } from "../ui/states";
import { accountSignInQuery, ownSignInWaysQuery } from "./transport";

/**
 * Tells a member who came in with a link, and has no other way to sign in, to set a password before the session ends:
 * the link works once, and the only administrator has nobody to ask for another. It leaves as soon as they have a
 * password or a passkey, and a failed read leaves it out.
 */
export function SetPasswordNotice({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation();
  const account = useQuery({ ...accountSignInQuery(access), meta: { shellBackground: true } });
  const lacksOwnWay = account.data !== undefined && account.data.offered
    // A password belongs to an email: without one there is nothing to set.
    && account.data.email !== null && account.data.password === null && account.data.passkeys.length === 0
    // A company that signs its members in with SAML gives them a way back in.
    && !account.data.companySignIn;
  // A company that connected Google or another provider signs its members in there.
  const ways = useQuery({ ...ownSignInWaysQuery(access), enabled: lacksOwnWay, meta: { shellBackground: true } });
  if (!lacksOwnWay || !ways.isSuccess || ways.data.providers.length > 0) return null;
  return (
    <Notice
      status="warning"
      title={t("account.setPasswordNotice")}
      description={t("account.setPasswordNoticeDetail")}
      action={<Button label={t("account.setPassword")} variant="secondary" href={workspaceHref("settings", { section: "account" })} />}
    />
  );
}
