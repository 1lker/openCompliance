import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ContentStack, Facts, NavigationRoot, PageFailure, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import { vendorRecordHref, type VendorRoute } from "./route";
import {
  changeVendor,
  dataSharedLabels,
  processingRoleLabels,
  tierLabels,
  type Vendor,
  type VendorDetail,
} from "./transport";
import type { Loaded } from "./useVendors";
import type { VendorTask } from "./VendorDrawers";
import { CertificateText, ReviewDue, VendorStatusText } from "./VendorFacts";
import { primaryLabels, primaryTask } from "./VendorRecord";

/**
 * Side peek over the Vendors register (DESIGN.md 1.2 & 1.3): shows the vendor's lifecycle state,
 * key facts, description, overflow menu, links to each tab, `Open full record`, and the next primary action.
 */
export function VendorPeek({
  access,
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
  onOwnerSaved,
  onTask,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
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
  onOwnerSaved: (vendor: Vendor) => void;
  onTask: (task: VendorTask) => void;
  onNavigate?: (event: MouseEvent) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detail = state.data?.vendor.id === route.peekId ? state.data : null;
  const missing = state.status === "missing";
  const vendor = missing ? null : (detail?.vendor ?? summary);

  const mark = vendor ? vendorMark(vendor.catalogVendorId) ?? undefined : undefined;
  const primary = vendor && detail ? primaryTask(vendor, { canManage, canApprove }) : null;
  const subtitle = vendor
    ? vendor.processingRole === "subprocessor" ? "Subprocessor · Vendor" : "Vendor"
    : undefined;

  const menuItems: MoreMenuProps["items"] = vendor && detail && canManage
    ? vendor.status === "ended"
      ? [{ label: "Reopen vendor", onClick: () => onTask("reopen") }]
      : [
        { label: "Edit details", onClick: () => onTask("edit") },
        ...(primary !== "tier" ? [{ label: "Answer tier questions", onClick: () => onTask("tier") }] : []),
        ...(primary !== "review" && vendor.tier ? [{ label: "Record review", onClick: () => onTask("review") }] : []),
        { type: "divider" as const },
        { label: "Offboard", variant: "destructive" as const, onClick: () => onTask("offboard") },
      ]
    : [];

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
      headerEndContent={vendor && menuItems.length > 0 ? (
        <MoreMenu label={`More actions for ${vendor.name}`} alignment="end" items={menuItems} />
      ) : undefined}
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
        <PageFailure
          kind="load"
          title="The vendor could not be loaded."
          onRetry={onRetry}
        />
      ) : !vendor ? (
        <PeekSkeleton label="Loading vendor" />
      ) : (
        <>
          <PeekBlock>
            <ContentStack>
              {state.status === "failed" && (
                <PageFailure
                  kind="refresh"
                  announcement="alert"
                  title="The vendor details could not be loaded."
                  onRetry={onRetry}
                />
              )}
              <VendorStatusText status={vendor.status} />
              <Facts
                placement="peek"
                items={[
                  {
                    label: "Owner",
                    value: (
                      <OwnerField
                        access={access}
                        owner={vendor.owner}
                        canChange={canManage && vendor.status !== "ended"}
                        onSave={async (ownerMemberId, requestId) => {
                          const { vendor: updated } = await changeVendor(access, vendor, "owner", requestId, { ownerMemberId }, new AbortController().signal);
                          onOwnerSaved(updated);
                        }}
                        onReload={onRetry}
                        onAuthFailure={onAccessChange}
                      />
                    ),
                  },
                  {
                    label: "Tier",
                    value: (
                      <Text color={vendor.tier ? undefined : "secondary"}>
                        {vendor.tier ? tierLabels[vendor.tier] : "No tier"}
                      </Text>
                    ),
                  },
                  { label: "Next review", value: <ReviewDue vendor={vendor} /> },
                  { label: "Certificate", value: <CertificateText vendor={vendor} /> },
                  { label: "Data shared", value: <Text>{dataSharedLabels[vendor.dataShared]}</Text> },
                  { label: "Processing role", value: <Text>{processingRoleLabels[vendor.processingRole]}</Text> },
                ]}
              />
              <Text>{vendor.service}</Text>
            </ContentStack>
          </PeekBlock>
          <PeekBlock title="Record sections">
            <Rows aria-label="Record sections">
              <ListItem
                label={(
                  <Link href={vendorRecordHref(route, vendor.id, "reviews")} hasUnderline onClick={onNavigate}>
                    Reviews
                  </Link>
                )}
                endContent={detail ? <Text type="supporting" color="secondary" hasTabularNumbers>{detail.reviews.length}</Text> : undefined}
              />
              <ListItem
                label={(
                  <Link href={vendorRecordHref(route, vendor.id, "details")} hasUnderline onClick={onNavigate}>
                    Details
                  </Link>
                )}
              />
              <ListItem
                label={(
                  <Link href={vendorRecordHref(route, vendor.id, "history")} hasUnderline onClick={onNavigate}>
                    History
                  </Link>
                )}
                endContent={<Text type="supporting" color="secondary" hasTabularNumbers>Revision {vendor.revision}</Text>}
              />
            </Rows>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
