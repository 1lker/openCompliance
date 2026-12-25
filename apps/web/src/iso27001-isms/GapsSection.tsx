import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import LinkPolicyDrawer from "../controls/LinkPolicyDrawer";
import { controlRecordHref } from "../controls/links";
import { packHref } from "../framework-packs/pack-display";
import { policyRecordHref } from "../policies/policyRoute";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { isAuthError, type ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  ContentStack,
  EmptyState,
  FilterBar,
  FilterFooter,
  InlineFact,
  InlineFacts,
  ItemLines,
  RegisterTable,
  RequirementCode,
  RowHoverActions,
} from "../ui/layout";
import { GAP_KIND_LABELS, gapReason } from "./labels";
import { iso27001IsmsKeys } from "./queries";
import { ISO27001_PACK_KEY, type Iso27001Route } from "./route";
import type { IsmsGap, IsmsGapKind } from "./transport";

const EMPTY_LINKED_POLICIES: ReadonlySet<string> = new Set();

const GAP_KIND_OPTIONS = [
  { value: "", get label() { return translate("allGapKinds"); } },
  ...(Object.keys(GAP_KIND_LABELS) as IsmsGapKind[]).map((kind) => ({
    value: kind,
    get label() { return GAP_KIND_LABELS[kind]; },
  })),
];

function gapHref(gap: IsmsGap): string {
  switch (gap.targetKind) {
    case "soa_entry":
      return packHref(ISO27001_PACK_KEY, gap.targetId);
    case "evidence_item":
      return controlRecordHref(gap.targetId, { tab: "evidence" });
    case "control":
      return controlRecordHref(gap.targetId, {
        tab: gap.kind === "required_policy_not_in_force" ? "mappings" : "evidence",
      });
    case "check":
      return workspaceHref("evidence", { check: gap.targetId });
    case "policy":
      return gap.targetId ? policyRecordHref(gap.targetId) : workspaceHref("policies");
    case "policies":
      return gap.referenceCode ? packHref(ISO27001_PACK_KEY, gap.referenceCode) : workspaceHref("policies");
    case "risk":
      return riskRecordHref(gap.targetId);
    default:
      return workspaceHref("frameworks");
  }
}

export default function GapsSection({
  access,
  gaps,
  hasSoa = true,
  route,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  gaps: readonly IsmsGap[];
  /** False when no Statement of Applicability (draft or approved) exists yet. */
  hasSoa?: boolean;
  route: Iso27001Route;
  onNavigate: (next: Partial<Iso27001Route>, replace?: boolean) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [linkingPolicyControlId, setLinkingPolicyControlId] = useState<string | undefined>();
  const needsSoaSetup = !hasSoa && gaps.length === 0;

  const commitQuery = useCallback((nextQ: string) => {
    onNavigate({ q: nextQ || null }, true);
  }, [onNavigate]);
  const searchField = useDebouncedSearch(route.q ?? "", commitQuery);

  function clearFilters() {
    searchField.reset("");
    onNavigate({ gapKind: null, q: null }, true);
  }

  const filteredGaps = useMemo(() => {
    const term = searchField.draft.trim().toLowerCase();
    return gaps.filter((gap) => {
      if (route.gapKind && gap.kind !== route.gapKind) return false;
      if (term) {
        const hay = `${gap.referenceCode ?? ""} ${gap.title} ${gapReason(gap)} ${GAP_KIND_LABELS[gap.kind]}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });
  }, [gaps, route.gapKind, searchField.draft]);

  const hasFilters = Boolean(route.gapKind || searchField.draft.trim());
  const hasInlinePolicyAction = filteredGaps.some(
    (gap) => gap.kind === "required_policy_not_in_force" && gap.targetKind === "control" && gap.targetId,
  );

  const columns: TableColumn<IsmsGap>[] = [
    {
      key: "title",
      header: t("gap"),
      width: proportional(3.2, { minWidth: 0 }),
      renderCell: (gap) => (
        <ItemLines
          lead={(
            <Link href={gapHref(gap)} color="inherit">
              {gap.title}
            </Link>
          )}
          body={gapReason(gap)}
        />
      ),
    },
    {
      key: "reference",
      header: t("reference"),
      width: pixel(120),
      renderCell: (gap) => (
        gap.referenceCode ? <Text><RequirementCode>{gap.referenceCode}</RequirementCode></Text> : <Text color="secondary">—</Text>
      ),
    },
    {
      key: "kind",
      header: t("gapKind"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (gap) => (
        <Text weight={gap.kind === "annex_a_evidence_not_defined" ? "semibold" : undefined}>
          {GAP_KIND_LABELS[gap.kind]}
        </Text>
      ),
    },
    ...(hasInlinePolicyAction ? [{
      key: "actions",
      header: <VisuallyHidden>{t("actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end" as const,
      renderCell: (gap: IsmsGap) => (
        gap.kind === "required_policy_not_in_force" && gap.targetKind === "control" && gap.targetId ? (
          <RowHoverActions>
            <MoreMenu
              label={t("actionsFor", { title: gap.title })}
              alignment="end"
              items={[{
                label: t("linkPolicy"),
                onClick: () => setLinkingPolicyControlId(gap.targetId),
              }]}
            />
          </RowHoverActions>
        ) : null
      ),
    }] : []),
  ];

  const narrowColumns: TableColumn<IsmsGap>[] = [
    {
      key: "title",
      header: t("gap"),
      renderCell: (gap) => (
        <ItemLines
          lead={(
            <Link href={gapHref(gap)} color="inherit">
              {gap.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{GAP_KIND_LABELS[gap.kind]}</InlineFact>
              {gap.referenceCode && <InlineFact><RequirementCode>{gap.referenceCode}</RequirementCode></InlineFact>}
            </InlineFacts>
          )}
          body={gapReason(gap)}
        />
      ),
    },
    ...(hasInlinePolicyAction ? [{
      key: "actions",
      header: <VisuallyHidden>{t("actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end" as const,
      renderCell: (gap: IsmsGap) => (
        gap.kind === "required_policy_not_in_force" && gap.targetKind === "control" && gap.targetId ? (
          <RowHoverActions>
            <MoreMenu
              label={t("actionsFor", { title: gap.title })}
              alignment="end"
              items={[{
                label: t("linkPolicy"),
                onClick: () => setLinkingPolicyControlId(gap.targetId),
              }]}
            />
          </RowHoverActions>
        ) : null
      ),
    }] : []),
  ];

  if (needsSoaSetup) {
    return (
      <ContentStack as="section" aria-label={t("iso27001ISMSGaps")}>
        <EmptyState
          headingLevel={2}
          variant="first-use"
          placement="region"
          hint={t("createAStatementOfApplicabilityToEvaluate")}
          action={(
            <Button
              label={t("openStatementOfApplicability")}
              variant="primary"
              onClick={() => onNavigate({ section: "soa" })}
            />
          )}
        >
          {t("statementOfApplicabilityNeeded")}</EmptyState>
      </ContentStack>
    );
  }

  return (
    <ContentStack as="section" aria-label={t("iso27001ISMSGaps")}>
      <FilterBar foldOnNarrow overflowLabels={overflowLabels}
        label={t("filterISMSGaps")}
        count={
          hasFilters
            ? t("ofGap", { count: gaps.length, length: formatCount(filteredGaps.length), length2: formatCount(gaps.length) })
            : t("gapCount", { count: gaps.length, length: formatCount(gaps.length) })
        }
      >
        <TextInput
          label={t("searchGaps")}
          isLabelHidden
          placeholder={t("searchGaps")}
          type="search"
          startIcon="search"
          hasClear
          value={searchField.draft}
          onChange={searchField.onChange}
          onKeyDown={searchField.onKeyDown}
        />
        <Selector
          label={t("gapKind")}
          isLabelHidden
          options={GAP_KIND_OPTIONS}
          value={route.gapKind ?? ""}
          onChange={(value) => {
            const nextKind = value && Object.hasOwn(GAP_KIND_LABELS, value)
              ? (value as IsmsGapKind)
              : null;
            const q = searchField.takeCommittedDraft();
            onNavigate({ gapKind: nextKind, q: q || null }, true);
          }}
        />
      </FilterBar>

      <RegisterTable<IsmsGap>
        kind="records"
        aria-label={t("iso27001ISMSGaps")}
        data={filteredGaps}
        idKey="id"
        columns={columns}
        narrowColumns={narrowColumns}
        isOneColumnList
        emptyState={hasFilters ? (
          <EmptyState
            variant="no-results"
            placement="region"
            action={(
              <Button
                label={t("clearFilters")}
                variant="secondary"
                onClick={clearFilters}
              />
            )}
          >
            {t("noGapsMatchTheCurrentFilter")}</EmptyState>
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("applicableAnnexAControlsRiskTreatmentsAcceptances")}
          >
            {t("noOpenISMSGapsFound")}</EmptyState>
        )}
      />
      <FilterFooter total={gaps.length} matching={filteredGaps.length} onClear={filteredGaps.length ? clearFilters : undefined} />

      <OverlayPresence value={linkingPolicyControlId ?? null}>
        {(controlId) => (
          <LinkPolicyDrawer
            access={access}
            controlId={controlId}
            linkedPolicyIds={EMPTY_LINKED_POLICIES}
            isOpen
            onClose={() => setLinkingPolicyControlId(undefined)}
            onLinked={(links) => {
              setLinkingPolicyControlId(undefined);
              toast.done(t("linkedPolicies", { count: links.length, length: formatCount(links.length) }));
              void queryClient.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
            }}
            onScopeFailure={(failure) => {
              setLinkingPolicyControlId(undefined);
              if (isAuthError(failure)) onAccessChange(failure);
            }}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
