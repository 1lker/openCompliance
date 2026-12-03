import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { GOOGLE_DIRECTORY_CALLBACK_PATH, GOOGLE_DIRECTORY_READ_SCOPE } from "./transport";

type ServerSettingRow = {
  key: string;
  description: string;
};

const SERVER_SETTINGS: ServerSettingRow[] = [
  {
    key: "OPEN_COMPLIANCE_GOOGLE_WORKSPACE",
    description:
      "Authorized non-demo workspace ID permitted to start Directory collections and store normalized runs.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CUSTOMER",
    description:
      "Immutable Google Workspace customer ID (for example C0123abcd). Do not use the my_customer alias.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_USER_IDS",
    description:
      "1 to 25 comma-separated immutable Directory user IDs for the selected super-admin roster.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID",
    description: "Google Cloud Web application OAuth 2.0 client ID.",
  },
  {
    key: "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
    description:
      "Container path to a read-only server-mounted secret file readable by UID 10001. Keep client secrets out of browser inputs and evidence.",
  },
];

export default function GoogleWorkspaceSetupGuidance({ workspaceId }: { workspaceId: string }) {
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
          Self-hosted configuration
        </Heading>
        <Text as="p" color="secondary">
          Google Workspace Directory uses on-demand, single-use 10-minute PKCE operator consent per
          collection. Open Compliance exchanges the code on the server, never holds standing OAuth
          tokens, and stores only normalized 2-Step Verification observations for the configured
          roster.
        </Text>
      </VStack>

      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Authentication prerequisite">
          <Text as="p">
            Shared OIDC sign-in with MFA enabled in private mode on a non-demo workspace (public
            HTTPS origin required for shared deployments).
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Authorized redirect URI (Web application OAuth client)">
          <Code className="gws-code">
            <bdi>{callbackUri}</bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Read-only Directory API scope">
          <Code className="gws-code">
            <bdi>{GOOGLE_DIRECTORY_READ_SCOPE}</bdi>
          </Code>
        </MetadataListItem>
        {workspaceId !== "demo" && (
          <MetadataListItem label="Current operator workspace">
            <Code className="gws-code">
              <bdi>{workspaceId}</bdi>
            </Code>
          </MetadataListItem>
        )}
        <MetadataListItem label="Callback confirmation">
          <Text as="p">
            After Google redirects to{" "}
            <Code size="inherit">
              <bdi>{GOOGLE_DIRECTORY_CALLBACK_PATH}</bdi>
            </Code>
            , submit the server-rendered confirmation form in the same browser within 10 minutes to
            restore the strict session cookie and record the run.
          </Text>
        </MetadataListItem>
      </MetadataList>

      <VStack gap={2}>
        <Heading level={3} id={settingsHeadingId}>
          Required server settings
        </Heading>
        <VStack className="gws-table-scroll">
          <Table
            aria-labelledby={settingsHeadingId}
            data={SERVER_SETTINGS}
            idKey="key"
            density="compact"
            columns={[
              {
                key: "key",
                header: "Environment variable",
                width: pixel(330),
                renderCell: (row) => (
                  <Code className="gws-code">
                    <bdi>{row.key}</bdi>
                  </Code>
                ),
              },
              {
                key: "description",
                header: "Requirement",
                width: proportional(1, { minWidth: 220 }),
                renderCell: (row) => <Text as="span">{row.description}</Text>,
              },
            ]}
          />
        </VStack>
      </VStack>
    </VStack>
  );
}
