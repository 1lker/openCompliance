import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { EvidenceSignIn } from "./EvidenceAccess";
import "./login.css";

export default function WorkspaceSignIn({
  view,
  onSuccess,
  appearanceMenu,
}: {
  view: "overview" | "evidence";
  onSuccess: () => void;
  appearanceMenu: ReactNode;
}) {
  return (
    <div className="workspace-sign-in">
      <header className="workspace-sign-in-header">
        <Text as="span" weight="semibold">Open Compliance</Text>
        {appearanceMenu}
      </header>
      <main className="workspace-sign-in-main">
        <VStack className="workspace-sign-in-panel" gap={4}>
          <Heading level={1}>
            {view === "overview" ? "Sign in to Open Compliance" : "Sign in to view evidence"}
          </Heading>
          <EvidenceSignIn onSuccess={onSuccess} showHeading={false} />
        </VStack>
      </main>
    </div>
  );
}
