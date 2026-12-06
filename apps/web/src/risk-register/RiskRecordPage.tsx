import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import { PageHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import RiskAcceptanceSection from "./RiskAcceptanceSection";
import RiskDetails from "./RiskDetails";
import RiskExceptions from "./RiskExceptions";
import RiskHistory from "./RiskHistory";
import { riskListHref, type RiskTab } from "./route";
import { RiskStatusCell } from "./riskStatus";
import TreatmentControls from "./TreatmentControls";
import { riskLevels, treatmentStrategies, type Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";

/**
 * Full record page for a risk (DESIGN.md pattern 1):
 * Breadcrumbs → PageHeader (title, statement, Reassess risk primary) → RecordFacts strip (one horizontal
 * MetadataList of 5 facts inside one Panel) → TabList (Treatment controls, Exceptions, Acceptance, Details, History).
 */
export default function RiskRecordPage({
  access,
  risk,
  status,
  tab,
  formOpen,
  loading,
  staleTreatmentPins,
  acceptanceHost,
  onTab,
  onRetry,
  onReassess,
  onAccessError,
  onStaleTreatmentPin,
  onReloadRisk,
}: {
  access: WorkspaceAccess;
  risk: Risk | undefined;
  status: "loading" | "ready" | "missing" | "error";
  tab: RiskTab;
  formOpen: boolean;
  loading: boolean;
  staleTreatmentPins: ReadonlySet<string>;
  acceptanceHost: AcceptanceHost;
  onTab: (tab: RiskTab) => void;
  onRetry: () => void;
  onReassess: (risk: Risk, buttonId: string) => void;
  onAccessError: (failure: unknown) => void;
  onStaleTreatmentPin: (pin: string) => void;
  onReloadRisk: (risk: Risk, signal: AbortSignal) => Promise<unknown>;
}) {
  useOwnPageHeader(true);
  useRecordTitle(risk?.title);
  const narrow = useIsNarrow();
  const heading = useRef<HTMLHeadingElement>(null);
  const loadedId = risk?.id;

  useLayoutEffect(() => {
    if (loadedId) heading.current?.focus();
  }, [loadedId]);

  const crumbs = (
    <Breadcrumbs label="Risk navigation">
      <BreadcrumbItem href={riskListHref()}>Risk register</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{risk?.title ?? "Risk"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (status === "missing") {
    return (
      <VStack gap={4}>
        {crumbs}
        <EmptyState headingLevel={1} title="Risk not found"
          description="It may not exist in this workspace."
          actions={<Link href={riskListHref()} hasUnderline>Back to risk register</Link>} />
      </VStack>
    );
  }

  if (!risk) {
    return (
      <VStack gap={4} aria-busy={status === "loading" ? "true" : undefined} aria-label="Loading risk">
        {crumbs}
        {status === "error" ? (
          <Banner status="error" role="alert" title="Could not load this risk."
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
        ) : (
          <VStack gap={3}>
            <Skeleton height="var(--spacing-8)" width="45%" />
            <Skeleton height="var(--spacing-12)" width="100%" />
            <Skeleton height="var(--spacing-12)" width="100%" />
          </VStack>
        )}
      </VStack>
    );
  }

  const reassessId = `reassess-risk-${risk.id}`;
  const treatmentPin = `${risk.id}:${risk.revision}`;

  return (
    <VStack gap={4}>
      {crumbs}
      <PageHeader
        title={risk.title}
        description={risk.riskStatement}
        headingRef={heading}
        primaryAction={(
          <Button
            id={reassessId}
            label="Reassess risk"
            variant="primary"
            isDisabled={formOpen || loading}
            onClick={() => onReassess(risk, reassessId)}
          />
        )}
      />
      <Panel>
        <MetadataList
          orientation={narrow ? "vertical" : "horizontal"}
          columns={narrow ? undefined : "multi"}
          label={narrow ? { position: "top" } : undefined}
        >
          <MetadataListItem label="Owner">
            <MemberPerson person={risk.owner} operator={risk.ownerActive} />
          </MetadataListItem>
          <MetadataListItem label="Likelihood">
            <Text color={risk.likelihood ? "primary" : "secondary"}>
              {risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Impact">
            <Text color={risk.impact ? "primary" : "secondary"}>
              {risk.impact ? riskLevels[risk.impact] : "Not assessed"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Treatment">
            <Text color={risk.treatment ? "primary" : "secondary"}>
              {risk.treatment ? treatmentStrategies[risk.treatment.strategy] : "None"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Status">
            <RiskStatusCell risk={risk} />
          </MetadataListItem>
        </MetadataList>
      </Panel>
      <TabList value={tab} onChange={(value) => onTab(value as RiskTab)} hasDivider aria-label="Risk sections">
        <Tab value="controls" label="Treatment controls" />
        <Tab value="exceptions" label="Exceptions" endContent={<Text type="supporting" hasTabularNumbers>{risk.exceptions.length}</Text>} />
        <Tab value="acceptance" label="Acceptance" />
        <Tab value="details" label="Details" />
        <Tab value="history" label="History" endContent={<Text type="supporting" hasTabularNumbers>{risk.revision}</Text>} />
      </TabList>
      {tab === "controls" && (
        <TreatmentControls
          key={treatmentPin}
          access={access}
          risk={risk}
          needsReload={staleTreatmentPins.has(treatmentPin)}
          onAccessError={onAccessError}
          onStaleRisk={() => onStaleTreatmentPin(treatmentPin)}
          onReloadRisk={(signal) => onReloadRisk(risk, signal)}
        />
      )}
      {tab === "exceptions" && <RiskExceptions exceptions={risk.exceptions} />}
      {tab === "acceptance" && (
        <RiskAcceptanceSection access={access} risk={risk} host={acceptanceHost} disabled={formOpen || loading} />
      )}
      {tab === "details" && <RiskDetails risk={risk} />}
      {tab === "history" && (
        <RiskHistory key={`${risk.id}:${risk.revision}`} current={risk} access={access} onAccessError={onAccessError} />
      )}
    </VStack>
  );
}
