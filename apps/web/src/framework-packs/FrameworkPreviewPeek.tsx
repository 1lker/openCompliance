import { formatInlineCount } from "../i18n/controlsFrameworks";
import { useTranslation } from "react-i18next";
import { packListName } from "./frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import {
  ContentStack,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  InlineFacts,
  PageFailure,
  RequirementOutline,
  TightStack,
  type OutlineItem,
} from "../ui/layout";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RecordSections } from "../ui/overlay/RecordSections";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets } from "../workspace-session/capabilities";
import { frameworkApplicabilityHref } from "./FrameworkApplicabilitySection";
import { CoverageText } from "../ui/status/CoverageText";
import { formatPackEdition, OriginLabel, PackStatus, packHref } from "./pack-display";
import { ReadinessFigure, readinessWords } from "./Readiness";
import { packAttributions } from "./packAttributions";
import { previewGapsQuery } from "./queries";
import { packKey, type PackSummary, type Requirement } from "./transport";
import { PeekNotFound } from "../ui/states";

function buildPreviewTreeItems(requirements: readonly Requirement[], query: string): {
  items: OutlineItem[];
  matchCount: number;
  totalCount: number;
} {
  const needle = query.trim().toLowerCase();
  const byId = new Map<string, Requirement>();
  for (const item of requirements) byId.set(item.identifier, item);

  const totalCount = requirements.filter((item) => item.state !== "section").length;
  let visible: Requirement[];
  let matchCount: number;
  if (!needle) {
    visible = [...requirements];
    matchCount = totalCount;
  } else {
    const matched = requirements.filter((item) =>
      `${item.identifier} ${item.title} ${item.description ?? ""}`.toLowerCase().includes(needle));
    matchCount = matched.filter((item) => item.state !== "section").length;
    const keep = new Set<string>();
    for (const item of matched) {
      let current: Requirement | undefined = item;
      while (current && !keep.has(current.identifier)) {
        keep.add(current.identifier);
        current = current.parent ? byId.get(current.parent) : undefined;
      }
    }
    visible = requirements.filter((item) => keep.has(item.identifier));
  }

  const children = new Map<string | null, Requirement[]>();
  for (const item of visible) {
    const siblings = children.get(item.parent ?? null) ?? [];
    siblings.push(item);
    children.set(item.parent ?? null, siblings);
  }
  const toNode = (item: Requirement): OutlineItem => {
    const nested = children.get(item.identifier);
    return {
      id: item.identifier,
      code: item.identifier,
      title: item.title,
      isRequirement: item.state !== "section",
      ...(nested ? { children: nested.map(toNode) } : {}),
    };
  };
  return {
    items: (children.get(null) ?? []).map(toNode),
    matchCount,
    totalCount,
  };
}

/**
 * Read-only searchable preview of an inactive framework's requirements, shared between the
 * catalog side peek (`?peek=pack:...`) and the direct inactive framework page (`/frameworks?pack=...`).
 */
export function InactivePackPreviewBody({
  access,
  pack,
  includeSummary = true,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  pack: PackSummary;
  includeSummary?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [query, setQuery] = useState("");
  const preview = useQuery(previewGapsQuery(access, pack));

  useEffect(() => {
    setQuery("");
  }, [pack.origin, pack.framework, pack.edition]);

  const reportedScopeError = useRef<unknown>(null);
  useLayoutEffect(() => {
    if (!(preview.error instanceof ControlScopeError)) {
      reportedScopeError.current = null;
      return;
    }
    if (reportedScopeError.current === preview.error) return;
    reportedScopeError.current = preview.error;
    onAccessChange();
  }, [onAccessChange, preview.error]);

  const unavailable = preview.isError && (
    preview.error instanceof ControlScopeError
    || isNotFoundError(preview.error)
    || isAuthError(preview.error)
    || (preview.error instanceof ApiError && preview.error.status === 400)
  );

  const { items, matchCount, totalCount } = useMemo(
    () => buildPreviewTreeItems(preview.data?.requirements ?? [], query),
    [preview.data?.requirements, query],
  );
  const attribution = pack.origin === "shipped" ? packAttributions[pack.framework] : undefined;
  // The page's facts name the same number beside the list. A phone shows them under the whole list, so it keeps the count.
  const narrow = useIsNarrow();
  const factsShowCount = !includeSummary && !narrow && totalCount === pack.requirementCount;

  return (
    <ContentStack>
      {includeSummary && (
        <PeekBlock title={t("summary")}>
          <TightStack>
            <Facts
              placement="peek"
              aria-label={t("frameworkPreviewSummary")}
              items={[
                { label: t("requirements"), value: <Text hasTabularNumbers>{pack.requirementCount}</Text> },
                { label: t("status"), value: <LifecycleText kind="framework" state="not_active" /> },
              ]}
            />
            {!attribution && <OriginLabel pack={pack} />}
          </TightStack>
        </PeekBlock>
      )}

      <PeekBlock title={t("requirementsPreview")}>
        {preview.isPending && !preview.data ? (
          <RegionSkeleton label={t("loadingRequirementsPreview")} rows={6} />
        ) : unavailable && !preview.data ? (
          <PeekNotFound title={t("frameworkUnavailable")} description={t("thisFrameworkIsNotAvailableInTheCurrent")} />
        ) : preview.isError && !preview.data ? (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("couldNotLoadRequirementsPreview")}
            onRetry={() => void preview.refetch()}
          />
        ) : totalCount === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("thisFrameworkPackDoesNotListAnyRequirements")}
          >
            {t("noRequirements")}
          </EmptyState>
        ) : (
          <ContentStack>
            <RequirementOutline
              key={packKey(pack)}
              stateKey={`preview:${packKey(pack)}`}
              items={items}
              isFiltered={Boolean(query.trim())}
              aria-label={t("recordRequirementsPreview", { value: packListName(pack) })}
              toolbar={(expand) => (
                <FilterBar
                  endContent={expand}
                  label={t("filterRequirementsPreview")}
                  count={
                    query.trim()
                      ? t("filteredRequirements", { count: totalCount, value: formatInlineCount(totalCount), shown: formatInlineCount(matchCount) })
                      : factsShowCount ? undefined
                        : t("requirementCount", { count: totalCount, value: formatInlineCount(totalCount) })
                  }
                >
                  <TextInput
                    label={t("searchRequirementsPreview")}
                    isLabelHidden
                    placeholder={t("searchRequirements")}
                    startIcon="search"
                    hasClear
                    value={query}
                    onChange={setQuery}
                  />
                </FilterBar>
              )}
            />
            {items.length === 0 && (
              <AstryxEmptyState
                headingLevel={3}
                isCompact
                title={t("noRequirementsMatch")}
                description={t("tryAnotherIdentifierOrTitle")}
                actions={<Button label={t("clearSearch")} variant="secondary" onClick={() => setQuery("")} />}
              />
            )}
            <FilterFooter total={totalCount} matching={matchCount} onClear={items.length ? () => setQuery("") : undefined} />
          </ContentStack>
        )}
      </PeekBlock>
      <TightStack>
        <Text type="supporting" color="secondary">{t("recordEdition", { value: formatPackEdition(pack) })}</Text>
        {includeSummary && <InlineFacts items={attribution
          ? [t("adaptedFrom12", { value: attribution.source, second: attribution.edition }), attribution.licence]
          : [pack.sourceNote, pack.licenceNote]} />}
      </TightStack>
    </ContentStack>
  );
}

/** Side peek opened when clicking an inactive framework on `/frameworks` so users can inspect before activating. */
export function FrameworkPreviewPeek({
  access,
  pack,
  isOpen,
  isActivating,
  onActivate,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  pack: PackSummary;
  isOpen: boolean;
  isActivating: boolean;
  onActivate: (pack: PackSummary) => void;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const canActivate =
    access.workspaceId !== "demo"
    && meets(access, "program_management:workspace");

  return (
    <PeekPanel
      isOpen={isOpen}
      onClose={onClose}
      title={packListName(pack)}
      mark={{ kind: "framework", id: pack.framework }}
      focusKey={`${pack.origin}/${pack.framework}/${pack.edition}`}
      footer={(
        <>
          <Button label={t("openFullPage")} variant="secondary" href={packHref(pack)} />
          {canActivate && !pack.active && (
            <Button
              label={t("activate1Text", { value: packListName(pack) })}
              variant="primary"
              isLoading={isActivating}
              onClick={() => onActivate(pack)}
            />
          )}
        </>
      )}
    >
      <InactivePackPreviewBody access={access} pack={pack} onAccessChange={onAccessChange} />
    </PeekPanel>
  );
}

/**
 * Side peek opened when clicking an active framework on `/frameworks`: its status with the day it was activated, its
 * readiness (the same figure as Home's tile) and coverage, and the framework page's sections. The row's "⋯" keeps
 * Deactivate; "Open full page" opens the framework.
 */
export function ActiveFrameworkPeek({
  pack,
  isIso,
  isOpen,
  onClose,
}: {
  pack: PackSummary;
  /** ISO/IEC 27001 opens on its own sections instead of Requirements and Applicability statements tabs. */
  isIso: boolean;
  isOpen: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const without = pack.requirementCount - pack.mappedRequirementCount;
  const coverage = pack.requirementCount === 0
    ? <Text color="secondary">{t("noRequirements")}</Text>
    : without > 0 ? (
      <CoverageText coverage="no_control" detail={(
        <Text as="span" hasTabularNumbers>{t("partOfTotal", { value: formatInlineCount(without), second: formatInlineCount(pack.requirementCount) })}</Text>
      )} />
    ) : undefined;
  const figure = pack.readiness;
  const readiness = !figure
    ? undefined
    : figure.percent === null || figure.percent === undefined
      ? <Text color="secondary">{readinessWords(figure, "short")}</Text>
      : <ReadinessFigure figure={figure} isLabelHidden />;
  return (
    <PeekPanel
      isOpen={isOpen}
      onClose={onClose}
      title={packListName(pack)}
      mark={{ kind: "framework", id: pack.framework }}
      focusKey={`${pack.origin}/${pack.framework}/${pack.edition}`}
      footer={<Button label={t("openFullPage")} variant="secondary" href={packHref(pack)} />}
    >
      <ContentStack>
        <PeekBlock title={t("summary")}>
          <TightStack>
            <Facts
              placement="peek"
              aria-label={t("frameworkSummary")}
              items={[
                { label: t("status"), value: <PackStatus pack={pack} /> },
                {
                  label: t("activeSince"),
                  value: pack.activation ? <Text><DateText value={pack.activation.recordedAt} /></Text> : undefined,
                },
                { label: t("requirementsMet"), value: readiness },
                { label: t("coverage"), value: coverage },
              ]}
            />
            {(pack.origin === "custom" || pack.assignedIdentifiers) && (
              <InlineFacts items={[<OriginLabel key="origin" pack={pack} />]} />
            )}
          </TightStack>
        </PeekBlock>
        {!isIso && (
          <RecordSections
            label={t("recordSections", { value: packListName(pack) })}
            sections={[
              { label: t("requirements"), href: packHref(pack), count: pack.requirementCount },
              { label: t("applicabilityStatements"), href: frameworkApplicabilityHref(pack) },
            ]}
          />
        )}
        <Text type="supporting" color="secondary">{t("recordEdition", { value: formatPackEdition(pack) })}</Text>
      </ContentStack>
    </PeekPanel>
  );
}
