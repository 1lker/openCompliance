import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { packListName } from "./frameworkFamilies";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import ApplicabilityStatements, {
  type ApplicabilityStatementsHost,
  type ApplicabilityStatementsRoutes,
} from "../applicability-statements/ApplicabilityStatements";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { packKey, type PackKey, type PackSummary } from "./transport";

const PEEK_PREFIX = "statement:";
const APPLICABILITY_EMPTY_DESCRIPTION =
  translate("documentWhichControlsApplyToYourProgramAnd");

/** Applicability statements routes: one framework's Applicability tab with `pack`, the Frameworks tab without it. */
function applicabilityRoutes(pack?: PackKey): ApplicabilityStatementsRoutes {
  const params = (extra: Record<string, string> = {}): Record<string, string> => (
    pack ? { pack: packKey(pack), tab: "applicability", ...extra } : { tab: "applicability", ...extra }
  );
  const href = (extra?: Record<string, string>) => workspaceHref("frameworks", params(extra));
  const search = (extra?: Record<string, string>) => `?${new URLSearchParams({ view: "frameworks", ...params(extra) })}`;
  return {
    listHref: () => href(),
    listSearch: () => search(),
    peekHref: (id) => href({ peek: `${PEEK_PREFIX}${id}` }),
    peekSearch: (id) => search({ peek: `${PEEK_PREFIX}${id}` }),
    pageHref: (id) => href({ statement: id }),
    pageSearch: (id) => search({ statement: id }),
  };
}

/** Link to the applicability statements list: one framework's Applicability tab with `pack`, the Frameworks tab without it. */
export function frameworkApplicabilityHref(pack?: PackKey): string {
  return applicabilityRoutes(pack).listHref();
}

/**
 * Per-framework Applicability tab for active non-ISO frameworks.
 * Keeps statement creation, peek, and full record pages inside `/frameworks?pack=<key>&tab=applicability`.
 */
export default function FrameworkApplicabilitySection({
  access,
  pack,
  tabs,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  pack: PackSummary;
  /** The framework page's tabs, drawn in one row with the list's search. */
  tabs: ApplicabilityStatementsHost["tabs"];
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const host = useMemo<ApplicabilityStatementsHost>(
    () => ({
      title: packListName(pack),
      mark: { kind: "framework", id: pack.framework },
      emptyDescription: APPLICABILITY_EMPTY_DESCRIPTION,
      breadcrumbs: (
        <Breadcrumbs label={t("frameworkNavigation")}>
          <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
          <BreadcrumbItem isCurrent>{packListName(pack)}</BreadcrumbItem>
        </Breadcrumbs>
      ),
      listDocumentTitle: t("applicabilityStatements1", { value: packListName(pack) }),
      detailListLabel: t("applicabilityStatements"),
      routes: applicabilityRoutes(pack),
      tabs,
    }),
    [pack, tabs],
  );

  return (
    <ApplicabilityStatements
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
      host={host}
    />
  );
}

/**
 * Top-level Frameworks tab for workspace-wide Applicability statements (`/frameworks?tab=applicability`).
 * Always reachable regardless of which frameworks are active (UX audit 2 Decision 8).
 */
export function WorkspaceApplicabilitySection({
  access,
  tabs,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  /** The Frameworks page's tabs, drawn in one row with the list's search. */
  tabs: ApplicabilityStatementsHost["tabs"];
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const host = useMemo<ApplicabilityStatementsHost>(
    () => ({
      title: t("frameworks"),
      emptyDescription: APPLICABILITY_EMPTY_DESCRIPTION,
      listDocumentTitle: t("applicabilityStatementsFrameworks"),
      detailListLabel: t("applicabilityStatements"),
      routes: applicabilityRoutes(),
      tabs,
    }),
    [tabs],
  );

  return (
    <ApplicabilityStatements
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
      host={host}
    />
  );
}
