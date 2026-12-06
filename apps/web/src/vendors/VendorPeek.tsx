import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, type MouseEvent } from "react";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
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
  operator,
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
  operator: boolean;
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
  const bodyRef = useRef<HTMLDivElement>(null);

  // Move focus to the peek's heading when opened so screen readers announce it without a focus ring (DESIGN.md 1.5).
  useEffect(() => {
    if (!route.peekId) return;
    const frame = window.requestAnimationFrame(() => {
      const dialog = bodyRef.current?.closest('dialog, [role="dialog"]');
      const title = dialog?.querySelector<HTMLElement>("h1, h2, h3, [role='heading']");
      if (!title) return;
      title.tabIndex = -1;
      title.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [route.peekId]);

  // J / K move to the next / previous vendor in the list while focus is outside text inputs (DESIGN.md 1.5).
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return;
      if (event.key === "j" && nextId) {
        event.preventDefault();
        onStep(nextId);
      } else if (event.key === "k" && previousId) {
        event.preventDefault();
        onStep(previousId);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [previousId, nextId, onStep]);

  const primary = operator && vendor && detail ? primaryTask(vendor) : null;
  const subtitle = vendor
    ? vendor.processingRole === "subprocessor" ? "Subprocessor · Vendor" : "Vendor"
    : undefined;

  const footer = vendor ? (
    <>
      <span onClick={onNavigate}>
        <Button
          label="Open full record"
          variant="secondary"
          href={vendorRecordHref(route, vendor.id)}
        />
      </span>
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
    <InfoDrawer title={vendor?.name ?? "Vendor"} subtitle={subtitle} isOpen onClose={onClose} footer={footer}>
      <VStack ref={bodyRef} gap={4}>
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
          <VStack gap={3} aria-busy="true" aria-label="Loading vendor">
            {[0, 1, 2].map((row) => <Skeleton key={row} height="var(--spacing-8)" />)}
          </VStack>
        ) : (
          <>
            {state.status === "failed" && (
              <Banner
                status="error"
                role="alert"
                title="The vendor details could not be loaded."
                endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
              />
            )}
            <VendorStatusText status={vendor.status} />
            <MetadataList>
              <MetadataListItem label="Owner"><VendorOwner vendor={vendor} /></MetadataListItem>
              <MetadataListItem label="Tier"><Text>{vendor.tier ? tierLabels[vendor.tier] : "No tier"}</Text></MetadataListItem>
              <MetadataListItem label="Next review"><ReviewDue vendor={vendor} /></MetadataListItem>
              <MetadataListItem label="Certificate"><CertificateText vendor={vendor} /></MetadataListItem>
              <MetadataListItem label="Data shared"><Text>{dataSharedLabels[vendor.dataShared]}</Text></MetadataListItem>
              <MetadataListItem label="Processing role"><Text>{processingRoleLabels[vendor.processingRole]}</Text></MetadataListItem>
            </MetadataList>
            <Text>{vendor.service}</Text>
            <Divider />
            <VStack gap={2}>
              <Heading level={3} accessibilityLevel={2}>Sections</Heading>
              <List aria-label="Vendor sections" hasDividers edge="flush">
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
              </List>
            </VStack>
          </>
        )}
      </VStack>
    </InfoDrawer>
  );
}
