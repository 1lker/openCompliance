import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import {
  GOOGLE_DIRECTORY_EXPORT_FILENAME,
  SOURCE_ERROR_DESCRIPTIONS,
} from "./transport";
import type {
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
    title: "Collection not found",
    description: "This collection is not available in your workspace.",
  },
  unexportable: {
    status: "error",
    title: "This collection cannot be exported",
    description:
      "The stored record did not pass the export checks or is larger than the 64 KiB export limit.",
  },
  integrity_failed: {
    status: "error",
    title: "The download did not match its fingerprint",
    description:
      "The file was not saved because its contents did not match the fingerprint or this workspace's collection.",
  },
  request_failed: {
    status: "error",
    title: "Could not export the collection",
    description: "The file could not be downloaded. Try again.",
  },
};

function buildVerifierCommand(): string {
  return [
    "docker run --rm --network none --read-only --user \"$(id -u):$(id -g)\" \\",
    `  --mount "type=bind,source=$PWD/${GOOGLE_DIRECTORY_EXPORT_FILENAME},target=/run.json,readonly" \\`,
    "  open-compliance-verifier verify-google-directory /run.json \"$expected_sha256\"",
  ].join("\n");
}

function FlagText({ isSet, setLabel, unsetLabel }: { isSet: boolean; setLabel: string; unsetLabel: string }) {
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={isSet ? "check" : "warning"} size="sm" color={isSet ? "secondary" : "warning"} />
      <Text as="span">{isSet ? setLabel : unsetLabel}</Text>
    </HStack>
  );
}

function accountState(account: GoogleDirectoryObservation): string {
  if (account.suspended && account.archived) return "Suspended and archived";
  if (account.suspended) return "Suspended";
  if (account.archived) return "Archived";
  return "Active";
}

function SourceCoverage({ run }: { run: NarrowedGoogleRecordedRun }) {
  const { receipt } = run;
  const selected = receipt.selectedUserIds.length;
  const read = receipt.observations.length;
  const covered = receipt.coverage === "complete";
  return (
    <VStack gap={1}>
      <HStack gap={1.5} vAlign="center" className="oc-status-text">
        <Icon icon={covered ? "check" : "warning"} size="sm" color={covered ? "secondary" : "warning"} />
        <Text as="span" hasTabularNumbers>
          {covered ? "Covered" : "Not covered"} · {read} of {selected} accounts read
        </Text>
      </HStack>
      {receipt.coverage === "incomplete" && (
        <Text as="p" type="supporting" color="secondary">
          {SOURCE_ERROR_DESCRIPTIONS[receipt.sourceError]}
        </Text>
      )}
    </VStack>
  );
}

function AccountObservationsSection({ run }: { run: NarrowedGoogleRecordedRun }) {
  const headingId = useId();
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <VStack as="section" aria-labelledby={headingId} gap={2}>
        <Heading level={3} id={headingId}>
          Selected accounts
        </Heading>
        <Banner
          status="warning"
          title="No account settings were recorded"
          description="The collection stopped before every selected account was read, so none of its readings were kept."
        />
      </VStack>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];

  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Selected accounts
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {observations.length} {observations.length === 1 ? "account" : "accounts"}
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
              header: "Google user",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (account) => (
                <VStack gap={0.5}>
                  <Identifier value={account.id} label="Google user ID" />
                  <Text as="span" type="supporting" color="secondary">
                    {account.isAdmin ? "Super-admin" : "Not a super-admin"} · {accountState(account)}
                  </Text>
                </VStack>
              ),
            },
            {
              key: "twoStep",
              header: "2-Step Verification",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (account) => (
                <VStack gap={0.5}>
                  <FlagText isSet={account.isEnrolledIn2Sv} setLabel="Enrolled" unsetLabel="Not enrolled" />
                  <FlagText isSet={account.isEnforcedIn2Sv} setLabel="Enforced" unsetLabel="Not enforced" />
                </VStack>
              ),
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

  if (!latest) {
    return (
      <VStack
        as="section"
        aria-labelledby={headingId}
        gap={3}
        className="gws-surface gws-surface-padded"
      >
        <Heading level={2} id={headingId}>
          Latest collection
        </Heading>
        <EmptyState
          title="No collection yet"
          description="Start a collection to record the 2-Step Verification settings of the selected super-admins and the check result."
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

  return (
    <VStack
      as="section"
      aria-labelledby={headingId}
      gap={4}
      className="gws-surface gws-surface-padded"
    >
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={0.5}>
          <Heading level={2} id={headingId}>
            Latest collection
          </Heading>
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            Collection {latest.id} · <DateText value={latest.recordedAt} withTime />
          </Text>
        </VStack>
        <Button
          label="Export collection"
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
        <VStack gap={3} className="gws-verified-pin">
          <Text as="p" role="status" weight="semibold">
            Downloaded {verifiedExport.filename}. The file matched its fingerprint.
          </Text>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="File fingerprint">
              <Identifier value={verifiedExport.sha256} label="file fingerprint" />
            </MetadataListItem>
          </MetadataList>
          <Text as="p" type="supporting" color="secondary">
            To check the file offline, set expected_sha256 to the fingerprint and run:
          </Text>
          <CodeBlock
            title="Check the file offline"
            language="sh"
            width="100%"
            isWrapped
            code={buildVerifierCommand()}
          />
        </VStack>
      )}

      <MetadataList columns="multi" label={{ position: "top" }}>
        <MetadataListItem label="Check result">
          <CheckResultBadge result={receipt.check.outcome} />
        </MetadataListItem>
        <MetadataListItem label="Source coverage">
          <SourceCoverage run={latest} />
        </MetadataListItem>
        <MetadataListItem label="Google customer">
          <Identifier value={receipt.customerId} label="Google customer ID" />
        </MetadataListItem>
      </MetadataList>

      <Divider />

      <AccountObservationsSection run={latest} />

      <Text as="p" type="supporting" color="secondary">
        The export holds the customer and account IDs. Keep it in private evidence storage.
      </Text>
    </VStack>
  );
}
