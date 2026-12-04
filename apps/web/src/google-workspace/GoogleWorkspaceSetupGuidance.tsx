import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { GOOGLE_DIRECTORY_CALLBACK_PATH, GOOGLE_SCOPES } from "./transport";

type ServerSettingRow = {
  key: string;
  description: string;
};

const SERVER_SETTINGS: ServerSettingRow[] = [
  {
    key: "OPEN_COMPLIANCE_GOOGLE_WORKSPACE",
    description: "The one workspace allowed to start collections and store their results.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CUSTOMER",
    description: "The permanent Google customer ID (for example C0123abcd), not the my_customer alias.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID",
    description: "The client ID of the Google Cloud web application.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
    description:
      "The path of the read-only file that holds the client secret, readable by user 10001. Never enter the secret in the browser.",
  },
  {
    key: "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
    description:
      "The server encryption secret. With it, Open Compliance keeps an encrypted refresh token so scheduled collections run without a browser. Without it, every collection needs an operator in Google.",
  },
];

export default function GoogleWorkspaceSetupGuidance() {
  const headingId = useId();
  const settingsHeadingId = useId();
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const callbackUri = `${origin}${GOOGLE_DIRECTORY_CALLBACK_PATH}`;

  return (
    <VStack
      as="section"
      aria-labelledby={headingId}
      gap={4}
      className="gws-surface gws-surface-padded"
    >
      <VStack gap={1}>
        <Heading level={2} id={headingId}>
          Self-hosted setup
        </Heading>
        <Text as="p" color="secondary">
          Open Compliance completes each approval on the server and stores the 2-Step Verification
          settings of the administrator roster and, when the encryption secret is set, an encrypted
          refresh token. Set these up once on your server.
        </Text>
      </VStack>

      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Sign-in requirement">
          <Text as="p">
            Shared single sign-in with multi-factor authentication, on a private workspace served
            over public HTTPS.
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Redirect address for the Google OAuth client">
          <Code className="gws-code">
            <bdi>{callbackUri}</bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Read-only access Google is asked for">
          <List density="compact" edge="flush">
            {GOOGLE_SCOPES.map((scope) => (
              <ListItem
                key={scope}
                label={
                  <Code className="gws-code">
                    <bdi>{scope}</bdi>
                  </Code>
                }
              />
            ))}
          </List>
        </MetadataListItem>
        <MetadataListItem label="After approving in Google">
          <Text as="p">
            Google returns to a confirmation page on this server. Confirm there, in the same
            browser within 10 minutes, to record the collection.
          </Text>
        </MetadataListItem>
      </MetadataList>

      <VStack gap={2}>
        <Heading level={3} id={settingsHeadingId}>
          Server settings
        </Heading>
        <List hasDividers aria-labelledby={settingsHeadingId}>
          {SERVER_SETTINGS.map((setting) => (
            <ListItem
              key={setting.key}
              label={
                <Code className="gws-code">
                  <bdi>{setting.key}</bdi>
                </Code>
              }
              description={
                <Text as="span" type="supporting" color="secondary">
                  {setting.description}
                </Text>
              }
            />
          ))}
        </List>
      </VStack>
    </VStack>
  );
}
