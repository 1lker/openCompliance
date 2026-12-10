import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import ApplicabilityStatements, {
  type ApplicabilityStatementsHost,
} from "../applicability-statements/ApplicabilityStatements";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { packKey, type PackKey, type PackSummary } from "./transport";

const PEEK_PREFIX = "statement:";

export function frameworkApplicabilityHref(pack: PackKey): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
  });
}

function frameworkApplicabilitySearch(pack: PackKey): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
  })}`;
}

function frameworkStatementPeekHref(pack: PackKey, id: string): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  });
}

function frameworkStatementPeekSearch(pack: PackKey, id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  })}`;
}

function frameworkStatementPageHref(pack: PackKey, id: string): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
    statement: id,
  });
}

function frameworkStatementPageSearch(pack: PackKey, id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
    statement: id,
  })}`;
}

/**
 * Per-framework Applicability tab for active non-ISO frameworks.
 * Keeps statement creation, peek, and full record pages inside `/frameworks?pack=<key>&tab=applicability`.
 */
export default function FrameworkApplicabilitySection({
  access,
  pack,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  pack: PackSummary;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const host = useMemo<ApplicabilityStatementsHost>(
    () => ({
      title: pack.name,
      mark: { kind: "framework", id: pack.framework },
      description: "Applicability statements cover the whole workspace and are shared across non-ISO frameworks.",
      emptyDescription: "Create a workspace-wide applicability statement to document which controls apply and why others are excluded.",
      breadcrumbs: (
        <Breadcrumbs label="Framework navigation">
          <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
          <BreadcrumbItem isCurrent>{pack.name}</BreadcrumbItem>
        </Breadcrumbs>
      ),
      listDocumentTitle: `Applicability · ${pack.name}`,
      detailListLabel: "Applicability",
      routes: {
        listHref: () => frameworkApplicabilityHref(pack),
        listSearch: () => frameworkApplicabilitySearch(pack),
        peekHref: (id) => frameworkStatementPeekHref(pack, id),
        peekSearch: (id) => frameworkStatementPeekSearch(pack, id),
        pageHref: (id) => frameworkStatementPageHref(pack, id),
        pageSearch: (id) => frameworkStatementPageSearch(pack, id),
      },
    }),
    [pack],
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
