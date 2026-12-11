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
const WORKSPACE_APPLICABILITY_DESCRIPTION =
  "Workspace-wide applicability statements shared across your active frameworks.";
const APPLICABILITY_EMPTY_DESCRIPTION =
  "Document which controls apply to your program and why others are excluded.";

export function workspaceApplicabilityHref(): string {
  return workspaceHref("frameworks", { tab: "applicability" });
}

function workspaceApplicabilitySearch(): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    tab: "applicability",
  })}`;
}

function workspaceStatementPeekHref(id: string): string {
  return workspaceHref("frameworks", {
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  });
}

function workspaceStatementPeekSearch(id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  })}`;
}

function workspaceStatementPageHref(id: string): string {
  return workspaceHref("frameworks", {
    tab: "applicability",
    statement: id,
  });
}

function workspaceStatementPageSearch(id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    tab: "applicability",
    statement: id,
  })}`;
}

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
      description: "",
      emptyDescription: APPLICABILITY_EMPTY_DESCRIPTION,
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

/**
 * Top-level Frameworks tab for workspace-wide Applicability statements (`/frameworks?tab=applicability`).
 * Always reachable regardless of which frameworks are active (UX audit 2 Decision 8).
 */
export function WorkspaceApplicabilitySection({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const host = useMemo<ApplicabilityStatementsHost>(
    () => ({
      title: "Frameworks",
      // Suppressed by the outer PageHostProvider (`mark={null}`) so the Frameworks tab heading carries no framework mark.
      mark: { kind: "framework", id: "iso-iec-27001" },
      description: WORKSPACE_APPLICABILITY_DESCRIPTION,
      emptyDescription: APPLICABILITY_EMPTY_DESCRIPTION,
      breadcrumbs: (
        <Breadcrumbs label="Frameworks navigation">
          <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
          <BreadcrumbItem isCurrent>Applicability statements</BreadcrumbItem>
        </Breadcrumbs>
      ),
      listDocumentTitle: "Applicability statements · Frameworks",
      detailListLabel: "Applicability statements",
      routes: {
        listHref: workspaceApplicabilityHref,
        listSearch: workspaceApplicabilitySearch,
        peekHref: workspaceStatementPeekHref,
        peekSearch: workspaceStatementPeekSearch,
        pageHref: workspaceStatementPageHref,
        pageSearch: workspaceStatementPageSearch,
      },
    }),
    [],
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
