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

/** How the dialog names the access the assistant reads with; an internal member's is their own role's. */
const accessNames: Record<WorkspaceAccess["role"], string> = {
  operator: "your own access",
  reviewer: "your auditor access",
  tester: "your tester access",
  participant: "your participant access",
};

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
      <InfoDialog title="Connect an AI assistant" purpose="required" hasHeaderClose={false} onClose={() => undefined}
        footer={<Button label="Allow" variant="primary" isLoading isDisabled />}>
        <Text as="p" color="secondary">Reading the request…</Text>
      </InfoDialog>
    );
  }
  if (!prompt.data) {
    const code = apiErrorCode(prompt.error);
    const unknown = code === "oauth_client_unknown" || code === "oauth_redirect_unregistered";
    return (
      <InfoDialog title={unknown ? "This sign-in link is not valid" : "Could not read the sign-in request"}
        onClose={onDone} closeLabel="Close">
        <Text as="p" color="secondary">
          {unknown
            ? "The assistant that sent you here is not registered with this workspace, or asked to return somewhere it did not register. Start connecting again from the assistant."
            : "Try again, or start connecting again from the assistant."}
        </Text>
      </InfoDialog>
    );
  }

  const { clientName, returnsTo, enabled, requestsChanges, problem } = prompt.data;
  const allowAs = { allow: true, ...grants(requestsChanges ? permission : "read") };
  const decideError = decide.error
    ? apiErrorCode(decide.error) === "ai_assistant_access_off"
      ? "An administrator turned AI assistant access off."
      : "Could not answer the assistant. Try again."
    : undefined;
  const refuse = (
    <Button label={problem ? `Return to ${clientName}` : "Cancel"} variant="secondary" isDisabled={leaving}
      onClick={() => decide.mutate({ allow: false, ...grants("read") })} />
  );
  let allow;
  if (problem) {
    allow = null;
  } else if (enabled) {
    allow = <Button label="Allow" variant="primary" isLoading={leaving} onClick={() => decide.mutate(allowAs)} />;
  } else if (canTurnOn) {
    allow = (
      <Button label="Turn on and allow" variant="primary" isLoading={isTurningOn || leaving}
        onClick={() => void onTurnOn().then(() => decide.mutate(allowAs), () => undefined)} />
    );
  } else {
    allow = <Button label="Allow" variant="primary" isDisabled />;
  }

  return (
    <InfoDialog
      title={`Connect ${clientName}?`}
      subtitle={`Returns to ${returnsTo}`}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Actions>{refuse}{allow}</Actions>}
    >
      <ContentStack>
        {problem && (
          <Banner status="error" title={`${clientName} sent a request this workspace cannot accept`}
            description={`Return to ${clientName} and connect again. (${problem})`} />
        )}
        {!problem && !enabled && (
          <Banner status="warning" title="AI assistant access is off"
            description={canTurnOn
              ? "Turning it on lets every member connect their own assistant."
              : "An administrator of this workspace has to turn it on first."} />
        )}
        {decideError && <Banner status="error" title={decideError} />}
        {!problem && requestsChanges ? (
          <>
            <Text as="p">
              <bdi>{clientName}</bdi> acts as you, within your role’s permissions.
            </Text>
            <AssistantPermissions value={permission} onChange={setPermission} disabled={leaving} />
            <Text as="p" color="secondary">
              Activity logs every read and change. Revoke access anytime under Your tokens.
            </Text>
          </>
        ) : (
          <ItemLines>
            <Text as="p">
              <bdi>{clientName}</bdi> will read this workspace as you, with {accessNames[access.role]}.
            </Text>
            <Text as="p" color="secondary">
              It cannot change anything, and Activity records every read. Disconnect it here at any time: it is listed
              under Your tokens.
            </Text>
          </ItemLines>
        )}
      </ContentStack>
    </InfoDialog>
  );
}
