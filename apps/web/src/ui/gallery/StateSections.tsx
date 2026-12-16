import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { Toast } from "@astryxdesign/core/Toast";
import { VStack } from "@astryxdesign/core/VStack";
import { failedToastBody } from "../feedback";
import { Region } from "../Region";
import { ActionLink } from "../layout/ActionLink";
import { Notice } from "../states/Notice";
import { PageFailure } from "../states/PageFailure";
import {
  CellPendingSkeleton,
  DividerRowsSkeleton,
  InlineTextSkeleton,
  PageSkeleton,
  PeekSkeleton,
  RegionSkeleton,
} from "../states/PageSkeleton";
import { RecordNotFound } from "../states/FullPageState";
import { Group, Specimen, WideSpecimen } from "./catalogue";

const asOf = "2026-12-03T09:00:00Z";

function noop() {}

/**
 * The state components as screens draw them: the Astryx `EmptyState` most registers pass, raw `Banner`s, stacked
 * notices, the toast cards `useActionToast` shows, and every skeleton. Synthetic copy; no real customer data.
 */
export function StateGroups() {
  return (
    <>
      <Group id="gallery-astryx-empty" title="Empty states as registers draw them">
        <WideSpecimen id="astryx-empty-page" label="A register with nothing recorded yet">
          <AstryxEmptyState
            headingLevel={2}
            title="No incidents recorded yet"
            description="Start a record to log response timelines, breach clocks, and follow-up actions."
            actions={<Button label="Record incident" variant="primary" />}
          />
        </WideSpecimen>
        <WideSpecimen id="astryx-empty-no-results" label="A search that matched nothing">
          <AstryxEmptyState
            isCompact
            headingLevel={2}
            title="No incidents match"
            description="Change or clear the filters to see more records."
            actions={<Button label="Clear filters" variant="secondary" />}
          />
        </WideSpecimen>
        <WideSpecimen id="astryx-empty-region" label="Inside a region">
          <Region title="Timeline">
            <AstryxEmptyState
              isCompact
              headingLevel={3}
              title="No timeline entries yet"
              description="Record detection, containment, assessment, and recovery milestones as they occur."
              actions={<Button label="Add timeline entry" variant="secondary" />}
            />
          </Region>
        </WideSpecimen>
        <WideSpecimen id="astryx-empty-way-out" label="With a way out">
          <AstryxEmptyState
            isCompact
            headingLevel={2}
            title="No vendors on this page"
            description="The list changed since this page was opened."
            actions={<ActionLink href="#" label="Back to vendors" />}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-banners" title="Banners">
        <WideSpecimen id="banner-info" label="Info">
          <Banner status="info" title="This framework is read-only in the example workspace" description="Changes you make are not saved." />
        </WideSpecimen>
        <WideSpecimen id="banner-warning" label="Warning, with its one action">
          <Banner
            status="warning"
            title="Datadog rate-limited API requests"
            description="Nothing was read because Datadog throttled requests beyond the retry budget. Run again later."
            endContent={<Button label="Run again" variant="secondary" />}
          />
        </WideSpecimen>
        <WideSpecimen id="banner-error" label="Error">
          <Banner
            status="error"
            title="Datadog refused the API or application key"
            description="Nothing was read from Datadog. One or both keys may have been rotated or revoked."
            collapsible={false}
          />
        </WideSpecimen>
        <WideSpecimen id="banner-stack" label="Two at once (to avoid)">
          <VStack gap={3}>
            <PageFailure kind="refresh" title="Could not refresh controls" loadedAt={asOf} onRetry={noop} />
            <Notice status="info" title="This control was retired on 3 Dec 2026." description="Its history stays." />
          </VStack>
        </WideSpecimen>
      </Group>

      <Group id="gallery-toasts" title="Toasts">
        <Specimen id="toast-done" label="Done, with Undo">
          <Toast
            type="info"
            body="Control saved"
            endContent={<Button label="Undo" variant="ghost" />}
            isAutoHide={false}
            autoHideDuration={0}
            onDismiss={noop}
          />
        </Specimen>
        <Specimen id="toast-failed" label="Failed, with Retry">
          <Toast
            type="error"
            body={failedToastBody("Could not archive the risk")}
            endContent={<Button label="Retry" variant="ghost" />}
            isAutoHide={false}
            autoHideDuration={0}
            onDismiss={noop}
          />
        </Specimen>
      </Group>

      <Group id="gallery-skeletons" title="Skeletons">
        <WideSpecimen id="skeleton-register" label="Register page">
          <PageSkeleton kind="register" label="Loading controls" rows={4} hideHeader />
        </WideSpecimen>
        <WideSpecimen id="skeleton-record" label="Record page">
          <PageSkeleton kind="record" label="Loading risk" hideHeader />
        </WideSpecimen>
        <WideSpecimen id="skeleton-connection" label="Connection page">
          <PageSkeleton kind="connection" label="Loading Datadog" hideHeader />
        </WideSpecimen>
        <WideSpecimen id="skeleton-region" label="Region">
          <Region title="Evidence">
            <RegionSkeleton label="Loading evidence" rows={3} />
          </Region>
        </WideSpecimen>
        <WideSpecimen id="skeleton-divider-rows" label="Divider rows">
          <DividerRowsSkeleton label="Loading comments" rows={3} />
        </WideSpecimen>
        <Specimen id="skeleton-peek" label="Peek">
          <PeekSkeleton label="Loading control" />
        </Specimen>
        <Specimen id="skeleton-inline" label="Inline text and a table cell">
          <VStack gap={2}>
            <InlineTextSkeleton label="Loading last run" />
            <Text>Last run <CellPendingSkeleton /></Text>
          </VStack>
        </Specimen>
      </Group>

      <Group id="gallery-record-not-found" title="Record not found">
        <WideSpecimen id="record-not-found" label="Inside the record's page">
          <RecordNotFound title="Risk not found" back={{ href: "#", label: "Back to risks" }} />
        </WideSpecimen>
      </Group>
    </>
  );
}
