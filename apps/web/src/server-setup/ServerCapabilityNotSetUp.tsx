import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { Region, Rows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";

/** A capability the server administrator turns on in the server's own settings, never on a page. */
export type ServerCapability = "document-storage" | "handoff-signing" | "notifications";

const GUIDE_BASE_URL = "https://github.com/1lker/openCompliance/blob/main/docs";

/** Each capability's own section of the self-hosting guides, where its setting names are. */
export const serverCapabilityGuideHref: Record<ServerCapability, string> = {
  "document-storage": `${GUIDE_BASE_URL}/evidence-documents.md`,
  "handoff-signing": `${GUIDE_BASE_URL}/offline-verification.md#verify-an-audit-handoff-package-offline`,
  notifications: `${GUIDE_BASE_URL}/notifications.md`,
};

const capabilityLabels: Record<ServerCapability, string> = {
  "document-storage": "Document storage",
  "handoff-signing": "Audit handoff signing",
  notifications: "Email and webhook notifications",
};

/** Where it is turned on, and that the steps follow. */
const SERVER_ADVICE = "Your server administrator turns it on in the server's settings, not on this page.";

/** The example workspace's server is shared, so it offers the guide and no steps. */
const EXAMPLE_ADVICE = "The example workspace cannot turn it on. Turn it on on your own server, as the guide describes.";

function Step({ label, detail }: { label: string; detail?: ReactNode }) {
  return <ListItem align="start" label={<Text>{label}</Text>} description={detail} />;
}

/**
 * The steps that turn a server capability on: the Compose file to add to the ones the server already starts
 * with (never a whole command, which would drop the files it uses today), what to keep with the backups, and
 * what to do on this page afterwards. The setting names stay in the guide; this page names only what a person copies.
 */
export function ServerTurnOnSteps({ capability }: { capability: ServerCapability }) {
  const { t } = useTranslation("evidence-connectors");
  const label = capabilityLabels[capability];
  return (
    <Region title={t("connectors.howToTurnItOn")}>
      <Rows listStyle="decimal" aria-label={`Steps to turn on ${label.toLowerCase()}`}>
        {capability === "document-storage" && (
          <>
            <Step
              label="Add this Compose file to the ones the server already starts with, then restart it:"
              detail={<CodeBlock code="-f compose.evidence-store.yaml" isWrapped />}
            />
            <Step label="Keep the document volume on an encrypted disk, and back it up with the database." />
            <Step label="Reload this page." />
          </>
        )}
        {capability === "handoff-signing" && (
          <>
            <Step
              label="Create the server's encryption secret in a file outside the checkout, readable only by the server:"
              detail={<CodeBlock code="openssl rand -base64 32 > encryption-secret && chmod 0400 encryption-secret" isWrapped />}
            />
            <Step
              label="Point the server's settings at that file, as the guide describes, add this Compose file to the ones the server already starts with, then restart it:"
              detail={<CodeBlock code="-f compose.encryption-secret.yaml" isWrapped />}
            />
            <Step label="Back the file up with the database. A signing key cannot be read under a lost secret." />
            <Step label="Reload this page. The first export creates the signing key." />
          </>
        )}
        {capability === "notifications" && (
          <>
            <Step label="Add your mail server, a webhook address, or both, to the server's settings, as the guide lists. Keep each password and signing secret in a file outside the checkout." />
            <Step label="Restart the server." />
            <Step label="Reload this page, then send a test message." />
          </>
        )}
      </Rows>
    </Region>
  );
}

/**
 * The state of a page whose server capability is not turned on: the plain `Not connected` state, what cannot
 * be done yet, and for an operator of a private workspace the capability's guide and, where `showSteps`, the
 * steps that turn it on. Show the steps once, on the page where the capability lives; elsewhere the guide link
 * is enough.
 */
export function ServerCapabilityNotSetUp({
  capability,
  consequence,
  access,
  headingLevel,
  labelledBy,
  showSteps = false,
}: {
  capability: ServerCapability;
  /** One sentence on what cannot be done until it is turned on. */
  consequence: string;
  access: WorkspaceAccess | undefined;
  headingLevel?: 2 | 3;
  /** The id of a heading that already names the capability. */
  labelledBy?: string;
  showSteps?: boolean;
}) {
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const isOperator = access !== undefined && access.workspaceId !== "demo" && !isRoleRestricted(access, "setup-check");
  return (
    <>
      <NotSetUp
        capability={capabilityLabels[capability]}
        labelledBy={labelledBy}
        headingLevel={headingLevel}
        access={access}
        consequence={consequence}
        setupGuideHref={serverCapabilityGuideHref[capability]}
        guideAdvice={isExampleWorkspace ? EXAMPLE_ADVICE : SERVER_ADVICE}
      />
      {showSteps && isOperator && settled && !isExampleWorkspace && <ServerTurnOnSteps capability={capability} />}
    </>
  );
}
