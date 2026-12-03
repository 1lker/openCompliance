import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { EvidenceSignIn } from "./EvidenceAccess";
import ExampleRoleChooser from "./example-roles/ExampleRoleChooser";
import type { ExampleRoleSwitch } from "./example-roles/useExampleRoster";
import type { ProtectedView } from "./workspace-session/types";
import "./login.css";

const signInHeadings: Record<ProtectedView, string> = {
  overview: "Sign in to Open Compliance",
  evidence: "Sign in to view evidence",
  engagements: "Sign in to view audit engagements",
  findings: "Sign in to view external findings",
  controls: "Sign in to view controls",
  "program-scope": "Sign in to view program scope",
  "risk-register": "Sign in to view the risk register",
  "applicability-statements": "Sign in to view applicability statements",
  policies: "Sign in to view policies",
  "assigned-policies": "Sign in to view assigned policies",
  members: "Sign in to manage members",
  activity: "Sign in to view activity",
  frameworks: "Sign in to view frameworks",
};

export default function WorkspaceSignIn({
  view,
  onSuccess,
  appearanceMenu,
  exampleRoles,
}: {
  view: ProtectedView;
  onSuccess: () => void;
  appearanceMenu: ReactNode;
  exampleRoles: ExampleRoleSwitch;
}) {
  return (
    <div className="workspace-sign-in">
      <header className="workspace-sign-in-header">
        <Text as="span" weight="semibold">Open Compliance</Text>
        {appearanceMenu}
      </header>
      <main className="workspace-sign-in-main">
        <VStack className="workspace-sign-in-panel" gap={4}>
          <Heading level={1}>{signInHeadings[view]}</Heading>
          <ExampleRoleChooser roles={exampleRoles} />
          {exampleRoles.state.kind === "ready" && <Divider />}
          <EvidenceSignIn onSuccess={onSuccess} showHeading={false} />
        </VStack>
      </main>
    </div>
  );
}
