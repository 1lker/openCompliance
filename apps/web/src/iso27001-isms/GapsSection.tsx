import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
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
  InlineFacts,
  RequirementCode,
} from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { ProofRow } from "../ui/layout/ProofRows";
import { GAP_KIND_LABELS } from "./labels";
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

/** The groups in the order a reader works them: what holds back the most requirements first, single checks last. */
const GAP_GROUPS: readonly IsmsGapKind[] = [
  "required_policy_not_in_force",
  "risk_no_treatment",
  "risk_accepted_unapproved",
  "treatment_item_overdue",
  "annex_a_unlinked",
  "annex_a_evidence_not_defined",
  "annex_a_evidence_missing_or_stale",
  "annex_a_check_failed",
];

/** How many gaps of one kind show before the rest is one press away. */
const GAPS_PREVIEW = 5;

/** What the server puts between the two names it joins into one title. */
const TITLE_JOINT = " — ";
/** What the server writes before the name of a control without any defined evidence; its group says it here. */
const NOT_DEFINED_PREFIX = `Evidence not defined${TITLE_JOINT}`;

/** The gaps whose title joins a control or risk with what it lacks. Every other title is one name, as a person wrote it. */
function hasJoinedTitle(gap: IsmsGap): boolean {
  return gap.kind === "treatment_item_overdue" || gap.targetKind === "evidence_item" || gap.targetKind === "check";
}

/**
 * The missing thing leads, its control or risk stands under it. A joined title with a dash of its own could be split
 * in the wrong place, so it stays whole.
 */
function gapWords(gap: IsmsGap): { name: string; parent?: string } {
  if (gap.kind === "annex_a_evidence_not_defined" && gap.title.startsWith(NOT_DEFINED_PREFIX)) {
    return { name: gap.title.slice(NOT_DEFINED_PREFIX.length) };
  }
  const [parent, name, ...more] = hasJoinedTitle(gap) ? gap.title.split(TITLE_JOINT) : [];
  return name && more.length === 0 ? { name, parent } : { name: gap.title };
}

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
        const hay = `${gap.referenceCode ?? ""} ${gap.title} ${gap.detail} ${GAP_KIND_LABELS[gap.kind]}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });
  }, [gaps, route.gapKind, searchField.draft]);

  const hasFilters = Boolean(route.gapKind || searchField.draft.trim());
  const groups = GAP_GROUPS
    .map((kind) => ({ kind, items: filteredGaps.filter((gap) => gap.kind === kind) }))
    .filter(({ items }) => items.length > 0);

  function gapRow(gap: IsmsGap) {
    const { name, parent } = gapWords(gap);
    const canLinkPolicy = gap.kind === "required_policy_not_in_force" && gap.targetKind === "control" && Boolean(gap.targetId);
    return (
      <ProofRow
        key={gap.id}
        tone={gap.severity === "high" ? "danger" : "attention"}
        title={name}
        detail={<InlineFacts items={[parent, gap.detail]} />}
        state={gap.referenceCode && !gap.detail.includes(gap.referenceCode) ? <RequirementCode>{gap.referenceCode}</RequirementCode> : undefined}
        href={gapHref(gap)}
        action={canLinkPolicy ? { label: t("linkPolicy"), onClick: () => setLinkingPolicyControlId(gap.targetId) } : undefined}
      />
    );
  }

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

      {groups.length > 0 ? groups.map(({ kind, items }) => (
        <DecisionGroup key={kind} title={GAP_KIND_LABELS[kind]} count={items.length} preview={GAPS_PREVIEW}>
          {items.map(gapRow)}
        </DecisionGroup>
      )) : hasFilters ? (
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
