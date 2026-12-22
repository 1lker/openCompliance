import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ItemLines, TextLink } from "../ui/layout";
import { meets } from "../workspace-session/capabilities";

/** Says that nobody else can approve the change and, to a member who may add someone, where to do that. */
export function NoOtherApprover({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("security-operations");
  return (
    <ItemLines>
      <Text color="secondary">{t("changes.noOtherApprover")}</Text>
      {meets(access, "workspace_administration:workspace") && (
        <Text color="secondary">
          <Trans
            ns="security-operations"
            i18nKey="changes.addApprover"
            components={{ members: <TextLink href={workspaceHref("members")}>{null}</TextLink> }}
          />
        </Text>
      )}
    </ItemLines>
  );
}
