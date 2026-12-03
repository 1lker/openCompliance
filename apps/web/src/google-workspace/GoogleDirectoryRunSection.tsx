import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { CheckResult, CheckTimestamp } from "../WorkspaceOverview";
import {
  GOOGLE_DIRECTORY_EXPORT_FILENAME,
  SOURCE_ERROR_DESCRIPTIONS,
} from "./transport";
import type {
  GoogleDirectoryCoverage,
  GoogleDirectoryObservation,
  GoogleExportErrorKind,
  GoogleExportState,
  NarrowedGoogleRecordedRun,
} from "./types";

const EXPORT_ERRORS: Record<
  GoogleExportErrorKind,
  { status: "warning" | "error"; title: string; description: string }
> = {
  outside_scope: {
    status: "warning",
    title: "Run outside operator scope",
    description:
      "The requested Google Directory run could not be found in this operator workspace scope.",
  },
  unexportable: {
    status: "error",
    title: "Stored receipt cannot be exported",
    description:
      "The stored Google Directory receipt failed replay validation or exceeded the 64 KiB portable export limit.",
  },
  integrity_failed: {
    status: "error",
    title: "Export integrity check failed",
    description:
      "The downloaded bundle was rejected because its bytes or metadata did not match the X-Content-SHA256 digest and workspace run scope.",
  },
  request_failed: {
    status: "error",
    title: "Could not export Directory run",
    description: "The portable Google Directory bundle could not be downloaded. Try again.",
  },
};

function SourceCoverageBadge({ coverage }: { coverage: GoogleDirectoryCoverage }) {
  return coverage === "complete" ? (
    <Badge
      variant="neutral"
      icon={<Icon icon="check" />}
      label="Complete"
      className="gws-coverage-badge gws-coverage-badge-complete"
    />
  ) : (
    <Badge
      variant="warning"
      icon={<Icon icon="warning" />}
      label="Incomplete"
      className="gws-coverage-badge gws-coverage-badge-incomplete"
    />
  );
}

function buildVerifierCommand(pinnedDigest: string): string {
  return [
    "docker run --rm --network none --read-only --user \"$(id -u):$(id -g)\" \\",
    `  --mount "type=bind,source=$PWD/${GOOGLE_DIRECTORY_EXPORT_FILENAME},target=/run.json,readonly" \\`,
    `  open-compliance-verifier verify-google-directory /run.json "${pinnedDigest}"`,
  ].join("\n");
}

function AccountObservationsSection({
  run,
}: {
  run: NarrowedGoogleRecordedRun;
}) {
  const headingId = useId();
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <VStack as="section" aria-labelledby={headingId} gap={2}>
        <Heading level={3} id={headingId}>
          Selected account observations
        </Heading>
        <Banner
          status="warning"
          title="No account observations recorded"
          description="Directory collection stopped before all selected accounts could be read, so no partial account observations were retained and the rule verdict is Insufficient evidence."
        />
      </VStack>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];

  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Selected account observations
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {observations.length} {observations.length === 1 ? "account" : "accounts"} observed
        </Text>
      </HStack>
      <VStack className="gws-table-scroll">
        <Table
          aria-labelledby={headingId}
          data={observations}
          idKey="id"
          density="compact"
          columns={[
            {
              key: "id",
              header: "Directory user ID",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (account) => (
                <Code className="gws-code">
                  <bdi>{account.id}</bdi>
                </Code>
              ),
            },
            {
              key: "isAdmin",
              header: "Super admin",
              width: pixel(124),
              renderCell: (account) => (
                <Text as="span" weight={account.isAdmin ? "normal" : "semibold"}>
                  {account.isAdmin ? "Yes" : "No"}
                </Text>
              ),
            },
            {
              key: "isEnrolledIn2Sv",
              header: "2SV enrolled",
              width: pixel(136),
              renderCell: (account) => (
                <Text as="span" weight={account.isEnrolledIn2Sv ? "normal" : "semibold"}>
                  {account.isEnrolledIn2Sv ? "Enrolled" : "Not enrolled"}
                </Text>
              ),
            },
            {
              key: "isEnforcedIn2Sv",
              header: "2SV enforced",
              width: pixel(136),
              renderCell: (account) => (
                <Text as="span" weight={account.isEnforcedIn2Sv ? "normal" : "semibold"}>
                  {account.isEnforcedIn2Sv ? "Enforced" : "Not enforced"}
                </Text>
              ),
            },
            {
              key: "suspended",
              header: "Suspended",
              width: pixel(112),
              renderCell: (account) => <Text as="span">{account.suspended ? "Yes" : "No"}</Text>,
            },
            {
              key: "archived",
              header: "Archived",
              width: pixel(112),
              renderCell: (account) => <Text as="span">{account.archived ? "Yes" : "No"}</Text>,
            },
          ]}
        />
      </VStack>
    </VStack>
  );
}

export default function GoogleDirectoryRunSection({
  latest,
  exportState,
  onExport,
}: {
  latest: NarrowedGoogleRecordedRun | null;
  exportState: GoogleExportState;
  onExport: (run: NarrowedGoogleRecordedRun) => void;
}) {
  const headingId = useId();
  const coverageHeadingId = useId();
  const verdictHeadingId = useId();
  const exportHeadingId = useId();

  if (!latest) {
    return (
      <VStack
        as="section"
        aria-labelledby={headingId}
        gap={3}
        className="gws-surface gws-surface-padded"
      >
        <Heading level={2} id={headingId}>
          Latest Directory run
        </Heading>
        <EmptyState
          title="No Directory runs recorded yet"
          description="Complete an on-demand operator consent to record source coverage, 2-Step Verification account observations, and the scoped rule evaluation."
          headingLevel={3}
          isCompact
        />
      </VStack>
    );
  }

  const { receipt } = latest;
  const isExporting = exportState.kind === "exporting" && exportState.runId === latest.id;
  const verifiedExport =
    exportState.kind === "verified" && exportState.runId === latest.id ? exportState : undefined;
  const exportError =
    exportState.kind === "error" && exportState.runId === latest.id
      ? EXPORT_ERRORS[exportState.errorKind]
      : undefined;
  const verifierDigest = verifiedExport ? verifiedExport.sha256 : "$expected_digest";

  return (
    <VStack
      as="section"
      aria-labelledby={headingId}
      gap={5}
      className="gws-surface gws-surface-padded"
    >
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={0.5}>
          <Heading level={2} id={headingId}>
            Latest Directory run
          </Heading>
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            Run <Code size="inherit"><bdi>{latest.id}</bdi></Code> · Recorded{" "}
            <CheckTimestamp value={latest.recordedAt} />
          </Text>
        </VStack>
      </HStack>

      <VStack className="gws-outcome-grid" gap={3}>
        <VStack
          as="section"
          aria-labelledby={coverageHeadingId}
          gap={2}
          className="gws-outcome-card"
        >
          <Heading level={3} id={coverageHeadingId} className="gws-card-heading">
            Source coverage
          </Heading>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <SourceCoverageBadge coverage={receipt.coverage} />
            {receipt.coverage === "incomplete" && (
              <Code className="gws-code">
                <bdi>{receipt.sourceError}</bdi>
              </Code>
            )}
          </HStack>
          <Text as="p" type="supporting" color="secondary">
            {receipt.coverage === "complete"
              ? "All selected Directory accounts in the configured roster were read."
              : SOURCE_ERROR_DESCRIPTIONS[receipt.sourceError]}
          </Text>
        </VStack>

        <VStack
          as="section"
          aria-labelledby={verdictHeadingId}
          gap={2}
          className="gws-outcome-card"
        >
          <Heading level={3} id={verdictHeadingId} className="gws-card-heading">
            Rule verdict
          </Heading>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <CheckResult status={receipt.check.outcome} />
          </HStack>
          <Text as="p" type="supporting" color="secondary">
            Rule{" "}
            <Code size="inherit" className="gws-code">
              <bdi>{receipt.check.ruleVersion}</bdi>
            </Code>
          </Text>
        </VStack>
      </VStack>

      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Run ID">
          <Code className="gws-code">
            <bdi>{latest.id}</bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Recorded (UTC)">
          <CheckTimestamp value={latest.recordedAt} />
        </MetadataListItem>
        <MetadataListItem label="Customer ID">
          <Code className="gws-code">
            <bdi>{receipt.customerId}</bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem
          label={`Selected user IDs (${receipt.selectedUserIds.length})`}
        >
          <HStack gap={1.5} wrap="wrap">
            {receipt.selectedUserIds.map((userId) => (
              <Code key={userId} className="gws-code">
                <bdi>{userId}</bdi>
              </Code>
            ))}
          </HStack>
        </MetadataListItem>
      </MetadataList>

      <Divider />

      <AccountObservationsSection run={latest} />

      <Divider />

      <VStack as="section" aria-labelledby={exportHeadingId} gap={3}>
        <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={0.5}>
            <Heading level={3} id={exportHeadingId}>
              Portable run export &amp; offline replay
            </Heading>
            <Text as="p" type="supporting" color="secondary">
              Downloads{" "}
              <Code size="inherit">
                <bdi>{GOOGLE_DIRECTORY_EXPORT_FILENAME}</bdi>
              </Code>{" "}
              after verifying the response{" "}
              <Code size="inherit">
                <bdi>X-Content-SHA256</bdi>
              </Code>{" "}
              digest and bundle scope in the browser. Keep exported customer and user IDs in private
              evidence storage.
            </Text>
          </VStack>
          <Button
            label="Export Directory run"
            variant="secondary"
            isLoading={isExporting}
            isDisabled={isExporting}
            onClick={() => onExport(latest)}
          />
        </HStack>

        {exportError && (
          <Banner
            status={exportError.status}
            role="alert"
            title={exportError.title}
            description={exportError.description}
          />
        )}

        {verifiedExport && (
          <VStack gap={2} className="gws-verified-pin">
            <Text as="p" role="status" weight="semibold">
              Verified portable bundle downloaded ({verifiedExport.filename}).
            </Text>
            <MetadataList label={{ position: "top" }}>
              <MetadataListItem label="Verified X-Content-SHA256">
                <Code className="gws-code">
                  <bdi>{verifiedExport.sha256}</bdi>
                </Code>
              </MetadataListItem>
            </MetadataList>
          </VStack>
        )}

        <CodeBlock
          title="Offline verification command"
          language="sh"
          width="100%"
          isWrapped
          hasCopyButton={false}
          code={buildVerifierCommand(verifierDigest)}
        />
      </VStack>
    </VStack>
  );
}
