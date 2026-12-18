import { useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { Region, Rows } from "../ui/layout";
import { Notice } from "../ui/states";
import { Person } from "../ui/Person";
import { signInHref } from "../workspace-session/useSignInLanding";
import { useExampleRoster } from "./useExampleRoster";

/**
 * Lets a visitor of the example workspace enter any roster role from the sign-in page. Entering a role is a
 * sign-in: it keeps the address the visitor asked for, as `requested` names it, by the rule of `signInHref`.
 */
export default function ExampleRoleChooser({
  requested,
  unknownHref,
}: {
  requested: string;
  unknownHref?: string;
}) {
  const { t } = useTranslation();
  const roles = useExampleRoster(true);
  // Default installs answer 404, so nothing is shown until the example roster arrives;
  // the access-code form below stays usable meanwhile.
  if (roles.state.kind !== "ready") return null;
  return (
    <Region
      isDescriptionShown
      title={t("example.title")}
      headingId="example-role-heading"
      description={roles.state.roster.readOnly
        ? t("example.demo")
        : t("example.choose")}
    >
      {roles.failed && <Notice status="error" title={t("example.failed")} />}
      <Rows aria-label={t("example.roles")}>
        {roles.state.roster.members.map((member) => (
          <ListItem
            key={member.memberId}
            label={(
              <Person
                person={{ id: member.memberId, displayName: member.displayName }}
                secondary={t(`example.role.${member.role}`)}
                inline
              />
            )}
            description={<Text type="supporting" color="secondary">{t(`example.summary.${member.role}`)}</Text>}
            endContent={roles.pendingMemberId === member.memberId
              ? <Spinner size="sm" aria-label={t("example.enter", { name: member.displayName })} />
              : <Icon icon="chevronRight" size="sm" />}
            isDisabled={roles.pendingMemberId !== null}
            onClick={() => roles.switchTo(member, (access) => signInHref(access, requested, unknownHref))}
          />
        ))}
      </Rows>
    </Region>
  );
}
