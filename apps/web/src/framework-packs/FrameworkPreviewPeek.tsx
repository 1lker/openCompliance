import { formatInlineCount } from "../i18n/controlsFrameworks";
import { useTranslation } from "react-i18next";
import { packListName } from "./frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TreeList, type TreeListItemData } from "@astryxdesign/core/TreeList";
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
  InlineFacts,
  PageFailure,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { DateText } from "../ui/DateText";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RecordSections } from "../ui/overlay/RecordSections";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { meets } from "../workspace-session/capabilities";
import { frameworkApplicabilityHref } from "./FrameworkApplicabilitySection";
import { FrameworkCoverage } from "./FrameworkCoverage";
import { formatPackEdition, OriginLabel, PackStatus, packHref } from "./pack-display";
import { ReadinessFigure, readinessWords } from "./Readiness";
import { packAttributions } from "./packAttributions";
import { previewGapsQuery } from "./queries";
import type { PackSummary, Requirement } from "./transport";
import { RequirementOutline } from "../ui/layout/RequirementOutline";

const protoVariant = () => localStorage.getItem("ocOutline") ?? "tree";

function buildPreviewTreeItems(requirements: readonly Requirement[], query: string): {
  items: TreeListItemData[];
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
  const toNode = (item: Requirement): TreeListItemData & { code: string; title: string } => {
    const nested = children.get(item.identifier);
    return {
      id: item.identifier,
      code: item.identifier,
      title: item.title,
      label: <Text><RequirementCode>{item.identifier}</RequirementCode> {item.title}</Text>,
      isExpanded: true,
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

  return (
    <ContentStack>
      {includeSummary && (
        <PeekBlock title={t("summary")}>
          <TightStack>
            <Facts
              placement="peek"
              aria-label={t("frameworkPreviewSummary")}
              items={[
                { label: t("edition"), value: <Text>{formatPackEdition(pack)}</Text> },
                { label: t("requirements"), value: <Text hasTabularNumbers>{pack.requirementCount}</Text> },
                { label: t("status"), value: <LifecycleText kind="framework" state="not_active" /> },
              ]}
            />
            {attribution ? (
              <InlineFacts
                items={[
                  t("adaptedFrom12", { value: attribution.source, second: attribution.edition }),
                  attribution.licence,
                ]}
              />
            ) : (
              <InlineFacts items={[<OriginLabel key="origin" pack={pack} />, pack.sourceNote, pack.licenceNote]} />
            )}
          </TightStack>
        </PeekBlock>
      )}

      <PeekBlock title={t("requirementsPreview")}>
        {preview.isPending && !preview.data ? (
          <RegionSkeleton label={t("loadingRequirementsPreview")} rows={6} />
        ) : unavailable && !preview.data ? (
          <AstryxEmptyState
            headingLevel={3}
            isCompact
            title={t("frameworkUnavailable")}
            description={t("thisFrameworkIsNotAvailableInTheCurrent")}
          />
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
            <FilterBar
              label={t("filterRequirementsPreview")}
              count={
                query.trim()
                  ? t("filteredRequirements", { count: totalCount, value: formatInlineCount(totalCount), shown: formatInlineCount(matchCount) })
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
            {items.length === 0 ? (
              <AstryxEmptyState
                headingLevel={3}
                isCompact
                title={t("noRequirementsMatch")}
                description={t("tryAnotherIdentifierOrTitle")}
                actions={<Button label={t("clearSearch")} variant="secondary" onClick={() => setQuery("")} />}
              />
            ) : (
              protoVariant() === "tree"
                ? <TreeList items={items} aria-label={t("recordRequirementsPreview", { value: packListName(pack) })} />
                : <RequirementOutline items={items as never} variant={protoVariant() as never} isFiltered={Boolean(query.trim())} aria-label={t("recordRequirementsPreview", { value: packListName(pack) })} />
            )}
          </ContentStack>
        )}
      </PeekBlock>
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
  const figure = pack.readiness;
  const readiness = !figure
    ? undefined
    : figure.percent === null || figure.percent === undefined
      ? <Text color="secondary">{readinessWords(figure, "short")}</Text>
      : <ReadinessFigure figure={figure} />;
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
                { label: t("edition"), value: <Text>{formatPackEdition(pack)}</Text> },
                { label: t("readiness"), value: readiness },
                { label: t("coverage"), value: <FrameworkCoverage pack={pack} /> },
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
      </ContentStack>
    </PeekPanel>
  );
}
