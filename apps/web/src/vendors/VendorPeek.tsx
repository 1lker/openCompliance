import { useTranslation } from "react-i18next";
import { formatInlineCount } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ContentStack, Facts, NavigationRoot, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { vendorMark } from "./catalog";
import { canReadReviewQuestions } from "./questionnaireRules";
import { vendorQuestionnaireHref, vendorRecordHref, type VendorRoute } from "./route";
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
import { awaitsFirstReview, primaryLabel, primaryTask, vendorMenuItems } from "./VendorRecord";
import { PeekNotFound } from "../ui/states";

/**
 * Side peek over the Vendors register (DESIGN.md 1.2 & 1.3): shows the vendor's lifecycle state,
 * key facts, description, overflow menu, `Open full record`, and the next primary action.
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
  const { t } = useTranslation("vendors");
  const detail = state.data?.vendor.id === route.peekId ? state.data : null;
  const missing = state.status === "missing";
  const vendor = missing ? null : (detail?.vendor ?? summary);

  const mark = vendor ? vendorMark(vendor.catalogVendorId) ?? undefined : undefined;
  const primary = vendor && detail ? primaryTask(vendor, { canManage, canApprove }) : null;
  const subtitle = vendor
    ? t(vendor.processingRole === "subprocessor" ? "peekSubprocessor" : "peekRevision", { number: formatInlineCount(vendor.revision) })
    : undefined;

  // The first review starts at the questionnaire when the viewer can read it, and otherwise at the review form.
  const startsAtQuestionnaire = vendor !== null && primary === "review" && awaitsFirstReview(vendor)
    && canReadReviewQuestions(access) && vendor.tier !== null;
  const menuItems: MoreMenuProps["items"] = vendor && detail && canManage
    ? vendorMenuItems(vendor, detail.tiering, primary, { canApprove, startsAtQuestionnaire }, onTask)
    : [];

  const footer = vendor ? (
    <>
      <NavigationRoot onClick={onNavigate}>
        <Button
          label={t("openFullRecord")}
          variant="secondary"
          href={vendorRecordHref(route, vendor.id)}
        />
      </NavigationRoot>
      {primary && vendor && detail && (startsAtQuestionnaire ? (
        <NavigationRoot onClick={onNavigate}>
          <Button
            label={primaryLabel(primary, vendor, detail.tiering)}
            variant="primary"
            href={vendorQuestionnaireHref(route, vendor.id)}
          />
        </NavigationRoot>
      ) : (
        <Button
          label={primaryLabel(primary, vendor, detail.tiering)}
          variant="primary"
          onClick={() => onTask(primary)}
        />
      ))}
    </>
  ) : undefined;

  return (
    <PeekPanel
      title={vendor?.name ?? t("vendor")}
      mark={mark}
      subtitle={subtitle}
      status={vendor ? <VendorStatusText status={vendor.status} /> : undefined}
      isOpen
      focusKey={route.peekId}
      onClose={onClose}
      onPrevious={previousId ? () => onStep(previousId) : undefined}
      onNext={nextId ? () => onStep(nextId) : undefined}
      headerEndContent={vendor && menuItems.length > 0 ? (
        <MoreMenu label={t("moreActions", { name: vendor.name })} alignment="end" items={menuItems} />
      ) : undefined}
      footer={footer}
    >
      {missing ? (
        <PeekNotFound title={t("vendorNotFound")} description={t("missingHint")} />
      ) : !vendor && state.status === "failed" ? (
        <PageFailure
          kind="load"
          title={t("vendorLoadFailed")}
          onRetry={onRetry}
        />
      ) : !vendor ? (
        <PeekSkeleton label={t("loadingVendor")} />
      ) : (
        <PeekBlock>
          <ContentStack>
            {state.status === "failed" && (
              <PageFailure
                kind="refresh"
                announcement="alert"
                title={t("detailsLoadFailed")}
                onRetry={onRetry}
              />
            )}
            <Facts
              placement="peek"
              items={[
                {
                  label: t("owner"),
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
                  label: t("tier"),
                  value: (
                    <Text color={vendor.tier ? undefined : "secondary"}>
                      {vendor.tier ? tierLabels[vendor.tier] : t("noTier")}
                    </Text>
                  ),
                },
                // What the vendor receives sets its tier's floor, so a reviewer reads it beside the tier.
                { label: t("dataShared"), value: <Text color={vendor.dataShared ? undefined : "secondary"}>{vendor.dataShared ? dataSharedLabels[vendor.dataShared] : t("notRecorded")}</Text> },
                // What the add form asked for stays readable here: the role, where the data is processed and who the contract is with.
                { label: t("processingRole"), value: <Text color={vendor.processingRole ? undefined : "secondary"}>{vendor.processingRole ? processingRoleLabels[vendor.processingRole] : t("notRecorded")}</Text> },
                { label: t("country"), value: <Text dir="auto" color={vendor.country ? undefined : "secondary"}>{vendor.country ?? t("notRecorded")}</Text> },
                {
                  label: t("legalEntity"),
                  value: (
                    <Text dir="auto" color={vendor.legalEntity ? undefined : "secondary"}>
                      {vendor.legalEntity ?? t("notRecorded")}
                    </Text>
                  ),
                },
                { label: t("nextReview"), value: <ReviewDue vendor={vendor} /> },
                { label: t("certificate"), value: <CertificateText vendor={vendor} /> },
                ...(detail
                  ? [{ label: t("reviews"), value: <Text hasTabularNumbers>{formatInlineCount(detail.reviews.length)}</Text> }]
                  : []),
              ]}
            />
            <PeekBlock title={t("serviceProvided")}>
              <Text>{vendor.service}</Text>
            </PeekBlock>
          </ContentStack>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
