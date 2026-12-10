import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import { ContentStack, Facts, NavigationRoot, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import { vendorRecordHref, type VendorRoute } from "./route";
import {
  dataSharedLabels,
  processingRoleLabels,
  tierLabels,
  type Vendor,
  type VendorDetail,
} from "./transport";
import type { Loaded } from "./useVendors";
import type { VendorTask } from "./VendorDrawers";
import { CertificateText, ReviewDue, VendorOwner, VendorStatusText } from "./VendorFacts";
import { primaryLabels, primaryTask } from "./VendorRecord";

/**
 * Side peek over the Vendors register (DESIGN.md 1.2 & 1.3): shows the vendor's lifecycle state,
 * key facts, description, links to each tab, `Open full record`, and the next primary action.
 */
export function VendorPeek({
  route,
  summary,
  state,
  canManage,
  canApprove,
  previousId,
  nextId,
  onClose,
  onStep,
  onRetry,
  onTask,
  onNavigate,
}: {
  route: VendorRoute;
  /** Row from the currently loaded list page, shown immediately while full details load. */
  summary: Vendor | null;
  state: Loaded<VendorDetail>;
  canManage: boolean;
  canApprove: boolean;
  previousId: string | null;
  nextId: string | null;
  onClose: () => void;
  onStep: (vendorId: string) => void;
  onRetry: () => void;
  onTask: (task: VendorTask) => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const detail = state.data?.vendor.id === route.peekId ? state.data : null;
  const missing = state.status === "missing";
  const vendor = missing ? null : (detail?.vendor ?? summary);

  const mark = vendor ? vendorMark(vendor.catalogVendorId) ?? undefined : undefined;
  const primary = vendor && detail ? primaryTask(vendor, { canManage, canApprove }) : null;
  const subtitle = vendor
    ? vendor.processingRole === "subprocessor" ? "Subprocessor · Vendor" : "Vendor"
    : undefined;

  const footer = vendor ? (
    <>
      <NavigationRoot onClick={onNavigate}>
        <Button
          label="Open full record"
          variant="secondary"
          href={vendorRecordHref(route, vendor.id)}
        />
      </NavigationRoot>
      {primary && (
        <Button
          label={primaryLabels[primary] ?? ""}
          variant="primary"
          onClick={() => onTask(primary)}
        />
      )}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={vendor?.name ?? "Vendor"}
      mark={mark}
      subtitle={subtitle}
      isOpen
      focusKey={route.peekId}
      onClose={onClose}
      onPrevious={previousId ? () => onStep(previousId) : undefined}
      onNext={nextId ? () => onStep(nextId) : undefined}
      footer={footer}
    >
      {missing ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Vendor not found"
          description="It may not exist, or it may not be shared with you."
        />
      ) : !vendor && state.status === "failed" ? (
        <Banner
          status="error"
          role="alert"
          title="The vendor could not be loaded."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      ) : !vendor ? (
        <PeekSkeleton label="Loading vendor" />
      ) : (
        <>
          <PeekBlock>
            <ContentStack>
              {state.status === "failed" && (
                <Banner
                  status="error"
                  role="alert"
                  title="The vendor details could not be loaded."
                  endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
                />
              )}
              <VendorStatusText status={vendor.status} />
              <Facts
                placement="peek"
                items={[
                  { label: "Owner", value: <VendorOwner vendor={vendor} /> },
                  { label: "Tier", value: <Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text> },
                  { label: "Next review", value: <ReviewDue vendor={vendor} /> },
                  { label: "Certificate", value: <CertificateText vendor={vendor} /> },
                  { label: "Data shared", value: <Text>{dataSharedLabels[vendor.dataShared]}</Text> },
                  { label: "Processing role", value: <Text>{processingRoleLabels[vendor.processingRole]}</Text> },
                ]}
              />
              <Text>{vendor.service}</Text>
            </ContentStack>
          </PeekBlock>
          <PeekBlock title="Sections">
            <Rows aria-label="Vendor sections">
              <ListItem label={(
                <Link href={vendorRecordHref(route, vendor.id, "reviews")} hasUnderline onClick={onNavigate}>
                  {detail ? `Reviews · ${detail.reviews.length}` : "Reviews"}
                </Link>
              )} />
              <ListItem label={(
                <Link href={vendorRecordHref(route, vendor.id, "details")} hasUnderline onClick={onNavigate}>
                  Details
                </Link>
              )} />
              <ListItem label={(
                <Link href={vendorRecordHref(route, vendor.id, "history")} hasUnderline onClick={onNavigate}>
                  {`History · Revision ${vendor.revision}`}
                </Link>
              )} />
            </Rows>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
