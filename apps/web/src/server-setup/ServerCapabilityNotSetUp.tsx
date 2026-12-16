import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { Region, Rows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";

/** A capability the server administrator turns on in the server's own settings, never on a page. */
export type ServerCapability = "document-storage" | "handoff-signing" | "notifications";

const t = i18n.getFixedT(null, "shell-home");
const GUIDE_BASE_URL = "https://github.com/1lker/openCompliance/blob/main/docs";

/** Each capability's own section of the self-hosting guides, where its setting names are. */
export const serverCapabilityGuideHref: Record<ServerCapability, string> = {
  "document-storage": `${GUIDE_BASE_URL}/evidence-documents.md`,
  "handoff-signing": `${GUIDE_BASE_URL}/offline-verification.md#verify-an-audit-handoff-package-offline`,
  notifications: `${GUIDE_BASE_URL}/notifications.md`,
};

const capabilityLabels: Record<ServerCapability, string> = {
  get "document-storage"() { return t("states.storage"); },
  get "handoff-signing"() { return t("states.signing"); },
  get notifications() { return t("states.channels"); },
};

/** Where it is turned on, and that the steps follow. */

/** The example workspace's server is shared, so it offers the guide and no steps. */

function Step({ label, detail }: { label: string; detail?: ReactNode }) {
  return <ListItem align="start" label={<Text>{label}</Text>} description={detail} />;
}

/**
 * The steps that turn a server capability on: the Compose file to add to the ones the server already starts
 * with (never a whole command, which would drop the files it uses today), what to keep with the backups, and
 * what to do on this page afterwards. The setting names stay in the guide; this page names only what a person copies.
 */
export function ServerTurnOnSteps({ capability }: { capability: ServerCapability }) {
  const { t: evidence } = useTranslation("evidence-connectors");
  const label = capabilityLabels[capability];
  return (
    <Region title={evidence("connectors.howToTurnItOn")}>
      <Rows listStyle="decimal" aria-label={t("states.steps", { label: label.toLocaleLowerCase(i18n.language) })}>
        {capability === "document-storage" && (
          <>
            <Step
              label={t("states.compose")}
              detail={<CodeBlock code="-f compose.evidence-store.yaml" isWrapped />}
            />
            <Step label={t("states.encrypt")} />
            <Step label={t("states.reload")} />
          </>
        )}
        {capability === "handoff-signing" && (
          <>
            <Step
              label={t("states.secret")}
              detail={<CodeBlock code="openssl rand -base64 32 > encryption-secret && chmod 0400 encryption-secret" isWrapped />}
            />
            <Step
              label={t("states.config")}
              detail={<CodeBlock code="-f compose.encryption-secret.yaml" isWrapped />}
            />
            <Step label={t("states.backup")} />
            <Step label={t("states.export")} />
          </>
        )}
        {capability === "notifications" && (
          <>
            <Step label={t("states.mail")} />
            <Step label={t("states.restart")} />
            <Step label={t("states.send")} />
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
        guideAdvice={isExampleWorkspace ? t("states.exampleSetup") : t("states.serverSetup")}
      />
      {showSteps && isOperator && settled && !isExampleWorkspace && <ServerTurnOnSteps capability={capability} />}
    </>
  );
}
