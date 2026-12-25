import { BackLink } from "../ui/layout/BackLink";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AssistantPermissions, grants, type Permission } from "./AssistantPermissions";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Actions, ContentStack, ItemLines } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import {
  decideAuthorization,
  readAuthorization,
  type AuthorizationDecision,
  type AuthorizationRequest,
} from "./transport";

/**
 * An AI assistant's sign-in (OAuth): the member allows ChatGPT, claude.ai or another client to read the workspace as
 * them, and, when the client asks for it, to make changes as them, and the browser returns to it with a one-time code.
 * DESIGN.md pattern 12's required dialog: it closes only by allowing or refusing, because the assistant waits for one
 * or the other.
 */
export function AuthorizeDialog({ access, authorization, canTurnOn, onTurnOn, isTurningOn, onDone }: {
  access: WorkspaceAccess;
  authorization: AuthorizationRequest;
  /** The member may turn the MCP server on (an administrator). */
  canTurnOn: boolean;
  onTurnOn: () => Promise<unknown>;
  isTurningOn: boolean;
  /** Leaves the request: the address loses its sign-in parameters. */
  onDone: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const prompt = useQuery({
    queryKey: ["ai-assistant-authorization", ...sessionScopeKey(access), JSON.stringify(authorization)],
    queryFn: ({ signal }) => readAuthorization(access, authorization, signal),
    retry: false,
  });
  // Reading only is the default: the member opts in to changes.
  const [permission, setPermission] = useState<Permission>("read");
  const decide = useMutation({
    mutationFn: (decision: AuthorizationDecision) =>
      decideAuthorization(access, authorization, decision, withRequestTimeout()),
    onSuccess: (redirectTo) => {
      window.location.assign(redirectTo);
      // A desktop app's own scheme opens the app and leaves this page where it is: close the request.
      if (!/^https?:/i.test(redirectTo)) onDone();
    },
  });
  const leaving = decide.isPending || decide.isSuccess;

  if (prompt.isPending) {
    return (
      <InfoDialog title={t("assistants.authorization.title")} purpose="required" hasHeaderClose={false} onClose={() => undefined}
        footer={<Button label={t("assistants.authorization.allow")} variant="primary" isLoading isDisabled />}>
        <Text as="p" color="secondary">{t("assistants.authorization.reading")}</Text>
      </InfoDialog>
    );
  }
  if (!prompt.data) {
    const code = apiErrorCode(prompt.error);
    const unknown = code === "oauth_client_unknown" || code === "oauth_redirect_unregistered";
    return (
      <InfoDialog title={unknown ? t("assistants.authorization.invalid") : t("assistants.authorization.failed")}
        onClose={onDone} closeLabel={t("assistants.authorization.close")}>
        <Text as="p" color="secondary">
          {unknown
            ? t("assistants.authorization.unknown")
            : t("assistants.authorization.tryAgain")}
        </Text>
      </InfoDialog>
    );
  }

  const { clientName, returnsTo, enabled, requestsChanges, problem } = prompt.data;
  const allowAs = { allow: true, ...grants(requestsChanges ? permission : "read") };
  const decideError = decide.error
    ? apiErrorCode(decide.error) === "ai_assistant_access_off"
      ? t("assistants.adminOff")
      : t("assistants.authorization.answerFailed")
    : undefined;
  const RefuseAction = problem ? BackLink : Button;
  const refuse = (
    <RefuseAction label={problem ? t("assistants.authorization.back", { clientName }) : t("assistants.authorization.cancel")} variant="secondary" isDisabled={leaving}
      onClick={() => decide.mutate({ allow: false, ...grants("read") })} />
  );
  let allow;
  if (problem) {
    allow = null;
  } else if (enabled) {
    allow = <Button label={t("assistants.authorization.allow")} variant="primary" isLoading={leaving} onClick={() => decide.mutate(allowAs)} />;
  } else if (canTurnOn) {
    allow = (
      <Button label={t("assistants.authorization.turnOnAndAllow")} variant="primary" isLoading={isTurningOn || leaving}
        onClick={() => void onTurnOn().then(() => decide.mutate(allowAs), () => undefined)} />
    );
  } else {
    allow = <Button label={t("assistants.authorization.allow")} variant="primary" isDisabled />;
  }

  return (
    <InfoDialog
      title={t("assistants.authorization.connect", { clientName })}
      subtitle={t("assistants.authorization.redirect", { returnsTo })}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Actions>{refuse}{allow}</Actions>}
    >
      <ContentStack>
        {problem && (
          <Banner status="error" title={t("assistants.authorization.problem", { clientName })}
            description={t("assistants.authorization.problemHint", { clientName, problem })} />
        )}
        {!problem && !enabled && (
          <Banner status="warning" title={t("assistants.accessOff")}
            description={canTurnOn
              ? t("assistants.authorization.enable")
              : t("assistants.authorization.enableAdmin")} />
        )}
        {decideError && <Banner status="error" title={decideError} />}
        {!problem && <Text as="p">{t("assistants.authorization.selfNamed", { clientName })}</Text>}
        {!problem && requestsChanges ? (
          <>
            <Text as="p">
              <Trans ns="workspace-admin" i18nKey="assistants.authorization.actsAsYou"
                components={{ client: <bdi>{clientName}</bdi> }}
              />
            </Text>
            <AssistantPermissions value={permission} onChange={setPermission} disabled={leaving} />
            <Text as="p" color="secondary">
              {t("assistants.authorization.revoke")}
            </Text>
          </>
        ) : (
          <ItemLines>
            <Text as="p">
              <Trans ns="workspace-admin" i18nKey="assistants.authorization.readAsYou"
                components={{ client: <bdi>{clientName}</bdi> }}
                values={{ access: t(`assistants.authorization.access.${access.role}`) }}
              />
            </Text>
            <Text as="p" color="secondary">
              {t("assistants.authorization.readOnly")}
            </Text>
          </ItemLines>
        )}
      </ContentStack>
    </InfoDialog>
  );
}
