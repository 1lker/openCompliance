import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  redirect,
  useMatch,
  useRouter,
  type ParsedLocation,
  type RouteComponent,
} from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { firstAllowedAuditsHref } from "../audits/AuditsShell";
import { CONNECTOR_RETURNS } from "../connector-return/connectorReturn";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { isEvidenceExceptionsRoute } from "../check-exceptions/readinessRoute";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { HIPAA_PACK_ID, RISK_ASSESSMENT_TAB } from "../hipaa-risk-assessment/route";
import { firstAllowedPrivacyHref } from "../privacy/PrivacyShell";
import { notePageBehindNavigation } from "../settings/pageBehind";
import { firstAllowedSettingsHref, isAccountSection } from "../settings/sections";
import { PublicTrustCenterShell } from "../trust-center/public/PublicTrustCenterShell";
import { PageFailure } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { isRouteRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { GuardedReloadButton } from "./GuardedReloadButton";
import {
  correctiveActionsPath,
  homePath,
  isCorrectiveActionQuery,
  workspaceHref,
  hrefForViewSearch,
  isKnownLegacyViewSearch,
  isUnknownLegacyViewSearch,
  publicTrustCenterAccessPath,
  signupPath,
  unsubscribePath,
  publicTrustCenterPath,
  viewPaths,
  viewSearchForLocation,
} from "./paths";
import { usePublicAppearanceMenu } from "./publicAppearance";
import { installWorkspaceScrollRestoration } from "./scrollRestoration";
import { embeddedHref, embeddedParent } from "./embedded";
import { parseUrlSearch, searchParams, stringifyUrlSearch } from "./search";
import { START_SCREEN_LOADERS } from "./startScreens";
import { ScreenLoadError, ViewRestrictedError, WorkspaceRouteError } from "./WorkspaceRouteOutlet";

/** The verified session access the routes check before they load; the workspace shell keeps it current. */
export type WorkspaceRouterContext = { session: { access?: WorkspaceAccess } };

function guardView(view: WorkspaceView) {
  return ({ context, location }: { context: WorkspaceRouterContext; location: ParsedLocation }) => {
    const search = viewSearchForLocation(location.pathname, location.searchStr);
    const { access } = context.session;
    const requests = view === "evidence" && isEvidenceRequestsRoute(search);
    const documents = view === "evidence" && isEvidenceDocumentsRoute(search);
    const exceptions = view === "evidence" && isEvidenceExceptionsRoute(search);
    const evidenceSessionRoute = view === "evidence"
      && (isFocusedExceptionRoute(search) || documents || requests || exceptions);
    if (isRouteRestricted(access, view, evidenceSessionRoute, requests, documents, exceptions)) {
      throw new ViewRestrictedError(view);
    }
  };
}

const loadedScreenRouteIds = new Set<string>();

/** True once a route's lazy screen module has resolved in this browser session. */
export function isScreenRouteLoaded(routeId: string): boolean {
  return loadedScreenRouteIds.has(routeId);
}

/**
 * Loads a screen's code. A failed load becomes the route's error state (the shared failure
 * banner with Retry) instead of `lazyRouteComponent`'s reload of the page on a module-load
 * error: WebKit cancels a screen's pending module load as soon as the user starts leaving the
 * page, and that reload would cancel the user's navigation and bring back the page they left.
 */
function screenModule(view: WorkspaceView, load: () => Promise<{ default: RouteComponent }>) {
  return () => load().catch((cause: unknown) => {
    throw new ScreenLoadError(view, cause);
  });
}

function LazyRoutePending({ children }: { children: ReactNode }) {
  const routeId = useMatch({ strict: false, shouldThrow: false, select: (match) => match.routeId });
  return routeId !== undefined && loadedScreenRouteIds.has(routeId) ? null : children;
}

/** A record's route (`/controls/$controlId`) loads as a record page, not as the list it belongs to. */
function ScreenPending({ view }: { view: WorkspaceView }) {
  const routeId = useMatch({ strict: false, shouldThrow: false, select: (match) => match.routeId });
  return <WorkspacePending view={view} record={routeId !== undefined && /\/\$[^/]+$/.test(routeId)} />;
}

function screenOptions(view: WorkspaceView, load: () => Promise<{ default: RouteComponent }>) {
  return {
    beforeLoad: guardView(view),
    component: lazyRouteComponent(screenModule(view, load)),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <ScreenPending view={view} />
      </LazyRoutePending>
    ),
    errorComponent: WorkspaceRouteError,
  };
}

function PublicTrustCenterPending() {
  const { t } = useTranslation("trust-center");
  const appearanceMenu = usePublicAppearanceMenu();
  return (
    <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
      <PageSkeleton kind="record" label={t("loading")} />
    </PublicTrustCenterShell>
  );
}

function PublicTrustCenterRouteError() {
  const { t } = useTranslation("trust-visitor");
  const appearanceMenu = usePublicAppearanceMenu();
  return (
    <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
      <PageFailure
        kind="load"
        headingLevel={2}
        title={t("loadError")}
        description={t("loadHint")}
        action={<GuardedReloadButton />}
      />
    </PublicTrustCenterShell>
  );
}

/** Both old setup-check addresses named the probes, now under Server health. */
function legacyViewHref(search: string) {
  const params = new URLSearchParams(search);
  if (params.get("view") === "setup-check" && !params.has("section")) {
    params.set("section", "server-health");
  }
  return hrefForViewSearch(params.toString());
}

const loadOverview = START_SCREEN_LOADERS.overview;
const ISO27001_PACK_ID = "shipped/iso-iec-27001/2022";

function hashSuffix(hash: string): string {
  return hash ? `#${hash}` : "";
}

/** Builds the workspace router: one route per workspace view, rendered inside `layout`. */
export function createWorkspaceRouter(layout: RouteComponent) {
  const rootRoute = createRootRouteWithContext<WorkspaceRouterContext>()({ component: layout });

  const legacyRedirectRoute = <const TPath extends string>(fromPath: TPath, toPath: string) =>
    createRoute({
      getParentRoute: () => rootRoute,
      path: fromPath,
      beforeLoad: ({ location }) => {
        throw redirect({
          href: `${toPath}${location.searchStr}${hashSuffix(location.hash)}`,
          replace: true,
        });
      },
    });

  const homeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: homePath,
    validateSearch: searchParams("signIn", "view", "peek", "setup"),
    ...screenOptions("overview", loadOverview),
    beforeLoad: (options) => {
      if (isKnownLegacyViewSearch(options.location.searchStr)) {
        throw redirect({
          href: `${legacyViewHref(options.location.searchStr)}${hashSuffix(options.location.hash)}`,
          replace: true,
        });
      }
      if (isUnknownLegacyViewSearch(options.location.searchStr)) return;
      guardView("overview")(options);
    },
  });
  /** Home is the overview's place; its old path keeps working by moving to Home with its search and the section it named. */
  const overviewRoute = legacyRedirectRoute(viewPaths.overview, homePath);
  const settingsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.settings,
    validateSearch: searchParams("section"),
    ...screenOptions("settings", () => import("./screens/SettingsIndexScreen")),
    beforeLoad: ({ context, location }) => {
      const { access } = context.session;
      if (!access) return;
      if (isAccountSection(location.searchStr)) return;
      const target = firstAllowedSettingsHref(access);
      if (!target) throw new ViewRestrictedError("settings");
      throw redirect({ href: target, replace: true });
    },
  });
  /** The account section's address is `/settings?section=account`; the path people guess for it leads there. */
  const settingsAccountRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.settings}/account`,
    beforeLoad: ({ location }) => {
      const params = new URLSearchParams(location.searchStr);
      params.set("section", "account");
      throw redirect({ href: workspaceHref("settings", params) + hashSuffix(location.hash), replace: true });
    },
  });
  const privacyRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.privacy,
    validateSearch: searchParams(),
    ...screenOptions("privacy", () => import("./screens/PrivacyIndexScreen")),
    beforeLoad: ({ context, location }) => {
      const { access } = context.session;
      if (!access) return;
      const target = firstAllowedPrivacyHref(access);
      if (!target) throw new ViewRestrictedError("privacy");
      const href = embeddedParent(access, location.searchStr) ? embeddedHref(target) : target;
      if (!href) throw new ViewRestrictedError("privacy");
      throw redirect({ href, replace: true });
    },
  });
  const auditsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.audits,
    validateSearch: searchParams(),
    ...screenOptions("audits", () => import("./screens/AuditsIndexScreen")),
    beforeLoad: ({ context, location }) => {
      const { access } = context.session;
      if (!access) return;
      const target = firstAllowedAuditsHref(access);
      if (!target) throw new ViewRestrictedError("audits");
      const href = embeddedParent(access, location.searchStr) ? embeddedHref(target) : target;
      if (!href) throw new ViewRestrictedError("audits");
      throw redirect({ href, replace: true });
    },
  });
  const evidenceRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.evidence,
    validateSearch: searchParams("check", "revision", "exception", "afterCheckedAt", "afterId", "afterResult", "renew", "propose", "section", "document",
      "state", "owner", "framework", "control", "page", "followUp", "result", "q", "provider", "repository", "peek", "classification",
      "scope", "runs"),
    ...screenOptions("evidence", () => import("./screens/EvidenceScreen")),
  });
  const evidenceRetentionRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["evidence-retention"],
    validateSearch: searchParams("tab", "evidenceClass", "status", "peek"),
    ...screenOptions("evidence-retention", () => import("./screens/EvidenceRetentionScreen")),
  });
  const engagementsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.engagements,
    validateSearch: searchParams("engagement", "section", "peek", "item", "check", "revision", "finding", "report", "followUp", "request", "after", "list", "q", "state"),
    ...screenOptions("engagements", START_SCREEN_LOADERS["engagements"]),
  });
  const findingsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.findings,
    validateSearch: searchParams("finding", "peek", "tab", "q", "status", "after"),
    ...screenOptions("findings", START_SCREEN_LOADERS["findings"]),
  });
  const governanceSearch = searchParams("section", "audit", "review", "nonconformity", "peek", "tab", "status", "source", "q", "before", "page", "revision", "engagementId", "new");
  const loadGovernance = () => import("./screens/InternalAuditsScreen");
  const internalAuditsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["internal-audits"],
    validateSearch: governanceSearch,
    ...screenOptions("internal-audits", loadGovernance),
    beforeLoad: (args) => {
      const query = new URLSearchParams(args.location.searchStr);
      if (isCorrectiveActionQuery(query)) {
        throw redirect({ href: workspaceHref("internal-audits", query) + hashSuffix(args.location.hash), replace: true });
      }
      guardView("internal-audits")(args);
    },
  });
  const correctiveActionsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: correctiveActionsPath,
    validateSearch: governanceSearch,
    ...screenOptions("internal-audits", loadGovernance),
  });
  const legacyAccessReviewsRoute = legacyRedirectRoute("/audits/access-reviews", viewPaths["access-reviews"]);
  const accessReviewsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["access-reviews"],
    validateSearch: searchParams("review", "status", "page", "q"),
    ...screenOptions("access-reviews", () => import("./screens/AccessReviewsScreen")),
  });
  const questionnairesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.questionnaires,
    validateSearch: searchParams("questionnaire", "status", "page", "q"),
    ...screenOptions("questionnaires", () => import("./screens/QuestionnairesScreen")),
  });
  const trendsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.trends,
    validateSearch: searchParams("from", "to", "by"),
    ...screenOptions("trends", () => import("./screens/TrendsScreen")),
  });
  const soc2DocumentsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["soc2-documents"],
    validateSearch: searchParams("document", "revision", "tab", "page"),
    ...screenOptions("soc2-documents", () => import("./screens/Soc2DocumentsScreen")),
  });
  const controlsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.controls,
    validateSearch: searchParams(
      "control", "request", "revision", "evidence", "starter", "owner", "review",
      "q", "applicability", "freshness", "framework", "sort", "group", "hide", "page", "peek", "tab", "from",
    ),
    ...screenOptions("controls", () => import("./screens/ControlsScreen")),
  });
  const controlRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.controls}/$controlId`,
    validateSearch: searchParams("tab", "revision", "from"),
    ...screenOptions("controls", () => import("./screens/ControlsScreen")),
  });
  const programScopeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["program-scope"],
    validateSearch: searchParams("show", "entry", "q"),
    ...screenOptions("program-scope", () => import("./screens/ProgramScopeScreen")),
  });
  const responsibilitiesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.responsibilities,
    validateSearch: searchParams(),
    ...screenOptions("responsibilities", () => import("./screens/ResponsibilitiesScreen")),
  });
  const programProfileRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["program-profile"],
    validateSearch: searchParams(),
    ...screenOptions("program-profile", () => import("./screens/ProgramProfileScreen")),
  });
  const peopleRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.people,
    validateSearch: searchParams("tab", "q", "status", "overdue", "group", "page", "peek", "period", "state", "standing", "accounts"),
    ...screenOptions("people", () => import("./screens/PeopleScreen")),
  });
  const governanceRegistersRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.governance,
    validateSearch: searchParams("tab", "q", "page", "peek", "record", "owner", "status", "due", "engagement"),
    ...screenOptions("governance", () => import("./screens/GovernanceScreen")),
  });
  const riskRegisterRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["risk-register"],
    validateSearch: searchParams("q", "peek", "risk", "tab", "list", "owner", "treatment", "status", "rating", "matrix", "sort", "group", "hide", "page", "asOf"),
    ...screenOptions("risk-register", () => import("./screens/RiskRegisterScreen")),
  });
  const incidentsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.incidents,
    validateSearch: searchParams("q", "kind", "severity", "state", "mode", "sort", "group", "hide", "before", "page", "peek", "new", "followUp", "owner"),
    ...screenOptions("incidents", () => import("./screens/IncidentsScreen")),
  });
  const incidentDetailRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.incidents}/$incidentId`,
    validateSearch: searchParams("tab", "from"),
    ...screenOptions("incidents", () => import("./screens/IncidentDetailScreen")),
  });
  const applicabilityRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["applicability-statements"],
    validateSearch: searchParams("peek", "statement"),
    ...screenOptions("applicability-statements", () => import("./screens/ApplicabilityStatementsScreen")),
  });
  const policiesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.policies,
    validateSearch: searchParams("q", "policy", "tab", "status", "state", "owner", "review", "page", "new", "find", "group", "show"),
    ...screenOptions("policies", () => import("./screens/PoliciesScreen")),
    beforeLoad: (args) => {
      const query = new URLSearchParams(args.location.searchStr);
      if (!query.has("policy") && query.get("tab") === "acknowledgements") {
        const filters = ["q", "state", "owner", "review", "status"];
        if (filters.some((key) => query.has(key))) {
          for (const key of filters) query.delete(key);
          throw redirect({ href: workspaceHref("policies", query) + hashSuffix(args.location.hash), replace: true });
        }
      }
      guardView("policies")(args);
    },
  });
  const policyRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.policies}/$policyId`,
    validateSearch: searchParams("tab", "status", "edit"),
    ...screenOptions("policies", () => import("./screens/PoliciesScreen")),
  });
  const assignedPoliciesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["assigned-policies"],
    validateSearch: searchParams("assignment", "page"),
    ...screenOptions("assigned-policies", START_SCREEN_LOADERS["assigned-policies"]),
  });
  const membersRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.members,
    validateSearch: searchParams("q", "peek"),
    ...screenOptions("members", () => import("./screens/MembersScreen")),
  });
  const scimRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.scim,
    validateSearch: searchParams(),
    ...screenOptions("scim", () => import("./screens/ScimScreen")),
  });
  const apiTokensRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["api-tokens"],
    validateSearch: searchParams("create", "rule", "q"),
    ...screenOptions("api-tokens", () => import("./screens/ApiTokensScreen")),
  });
  const aiAssistantsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["ai-assistants"],
    // An AI assistant's sign-in (OAuth) sends the member here with its request.
    validateSearch: searchParams(
      "client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "resource", "scope",
    ),
    ...screenOptions("ai-assistants", () => import("./screens/AiAssistantsScreen")),
  });
  const activityRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.activity,
    validateSearch: searchParams("q", "actor", "recordType", "recordId", "kind", "from", "to", "reads", "peek", "before"),
    ...screenOptions("activity", () => import("./screens/ActivityScreen")),
  });
  const githubRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.github,
    validateSearch: searchParams("code", "state", "tests", "installation_id", "setup_action"),
    ...screenOptions("github", () => import("./screens/GitHubScreen")),
  });
  const inboxRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.inbox,
    validateSearch: searchParams("q", "item"),
    ...screenOptions("inbox", () => import("./screens/InboxScreen")),
  });
  const myWorkRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["my-work"],
    validateSearch: searchParams("scope", "q", "kind", "urgency", "pages", "peek"),
    ...screenOptions("my-work", START_SCREEN_LOADERS["my-work"]),
  });
  const vendorsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.vendors,
    validateSearch: searchParams("list", "q", "status", "tier", "owner", "sort", "group", "hide", "before", "page", "peek", "vendor", "tab", "item", "review"),
    ...screenOptions("vendors", () => import("./screens/VendorsScreen")),
  });
  const changesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.changes,
    validateSearch: searchParams("q", "from", "to", "state", "type", "category", "source", "sort", "group", "hide", "after", "page", "peek"),
    ...screenOptions("changes", () => import("./screens/ChangeRecordsScreen")),
  });
  const changeDetailRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.changes}/$changeId`,
    validateSearch: searchParams("tab", "q", "from", "to", "state", "type", "category", "source", "sort", "group", "hide", "after", "page"),
    ...screenOptions("changes", () => import("./screens/ChangeRecordDetailScreen")),
  });
  const frameworksRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.frameworks,
    validateSearch: searchParams(
      "pack", "tab", "section", "requirement", "starter", "missing", "period", "state", "q",
      "baseline", "level", "riskClass", "role", "specificationType", "appliesFrom",
      "version", "entry", "snapshot", "domain", "risk", "gapKind", "engagementId", "statement", "peek", "page", "historyPage",
    ),
    ...screenOptions("frameworks", () => import("./screens/FrameworksScreen")),
  });
  /** Legacy ISO/IEC 27001 ISMS path redirects directly into the ISO framework page (even when signed out). */
  const iso27001IsmsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["iso27001-isms"],
    beforeLoad: ({ location }) => {
      const source = new URLSearchParams(location.searchStr);
      const target = new URLSearchParams();
      target.set("pack", source.get("pack") || ISO27001_PACK_ID);
      for (const [key, value] of source) {
        if (key === "pack" || key === "view") continue;
        target.append(key, value);
      }
      throw redirect({
        href: `${viewPaths.frameworks}?${target.toString()}${hashSuffix(location.hash)}`,
        replace: true,
      });
    },
  });
  /** The HIPAA risk assessments are a tab of the HIPAA Security Rule page: their old path opens it (even when signed out). */
  const hipaaRiskAssessmentRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["hipaa-risk-assessment"],
    beforeLoad: ({ location }) => {
      const target = new URLSearchParams({ pack: HIPAA_PACK_ID, tab: RISK_ASSESSMENT_TAB });
      if (new URLSearchParams(location.searchStr).get("embed") === "1") target.set("embed", "1");
      throw redirect({
        href: `${viewPaths.frameworks}?${target.toString()}${hashSuffix(location.hash)}`,
        replace: true,
      });
    },
  });
  const hipaaRiskAssessmentRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths["hipaa-risk-assessment"]}/$assessmentId`,
    validateSearch: searchParams("tab", "version", "peek", "answer", "rating"),
    ...screenOptions("hipaa-risk-assessment", () => import("./screens/HipaaRiskAssessmentRecordScreen")),
  });
  const googleWorkspaceRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["google-workspace"],
    validateSearch: searchParams(CONNECTOR_RETURNS["google-workspace"].param),
    ...screenOptions("google-workspace", () => import("./screens/GoogleWorkspaceScreen")),
  });
  const googleCloudRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["google-cloud"],
    validateSearch: searchParams(),
    ...screenOptions("google-cloud", () => import("./screens/GoogleCloudScreen")),
  });
  const slackRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.slack,
    validateSearch: searchParams(CONNECTOR_RETURNS.slack.param),
    ...screenOptions("slack", () => import("./screens/SlackScreen")),
  });
  const emailDomainsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["email-domains"],
    validateSearch: searchParams(),
    ...screenOptions("email-domains", () => import("./screens/EmailDomainsScreen")),
  });
  const azureRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.azure,
    validateSearch: searchParams(),
    ...screenOptions("azure", () => import("./screens/AzureScreen")),
  });
  const awsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.aws,
    validateSearch: searchParams(),
    ...screenOptions("aws", () => import("./screens/AwsScreen")),
  });
  const entraRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.entra,
    validateSearch: searchParams(),
    ...screenOptions("entra", () => import("./screens/EntraScreen")),
  });
  const oktaRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.okta,
    validateSearch: searchParams(),
    ...screenOptions("okta", () => import("./screens/OktaScreen")),
  });
  const ripplingRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.rippling,
    validateSearch: searchParams(),
    ...screenOptions("rippling", () => import("./screens/RipplingScreen")),
  });
  const jumpcloudRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.jumpcloud,
    validateSearch: searchParams(),
    ...screenOptions("jumpcloud", () => import("./screens/JumpcloudScreen")),
  });
  const supabaseRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.supabase,
    validateSearch: searchParams(),
    ...screenOptions("supabase", () => import("./screens/SupabaseScreen")),
  });
  const vercelRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.vercel,
    validateSearch: searchParams(),
    ...screenOptions("vercel", () => import("./screens/VercelScreen")),
  });
  const cloudflareRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.cloudflare,
    validateSearch: searchParams(),
    ...screenOptions("cloudflare", () => import("./screens/CloudflareScreen")),
  });
  const netlifyRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.netlify,
    validateSearch: searchParams(),
    ...screenOptions("netlify", () => import("./screens/NetlifyScreen")),
  });
  const renderRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.render,
    validateSearch: searchParams(),
    ...screenOptions("render", () => import("./screens/RenderScreen")),
  });
  const digitaloceanRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.digitalocean,
    validateSearch: searchParams(),
    ...screenOptions("digitalocean", () => import("./screens/DigitalOceanScreen")),
  });
  const mongodbAtlasRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["mongodb-atlas"],
    validateSearch: searchParams(),
    ...screenOptions("mongodb-atlas", () => import("./screens/MongoDbAtlasScreen")),
  });
  const intuneRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.intune,
    validateSearch: searchParams(),
    ...screenOptions("intune", () => import("./screens/IntuneScreen")),
  });
  const jamfProRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["jamf-pro"],
    validateSearch: searchParams(),
    ...screenOptions("jamf-pro", () => import("./screens/JamfProScreen")),
  });
  const kandjiRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.kandji,
    validateSearch: searchParams(),
    ...screenOptions("kandji", () => import("./screens/KandjiScreen")),
  });
  const azureDevOpsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["azure-devops"],
    validateSearch: searchParams(),
    ...screenOptions("azure-devops", () => import("./screens/AzureDevOpsScreen")),
  });
  const bitbucketRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.bitbucket,
    validateSearch: searchParams(),
    ...screenOptions("bitbucket", () => import("./screens/BitbucketScreen")),
  });
  const gitlabRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.gitlab,
    validateSearch: searchParams(),
    ...screenOptions("gitlab", () => import("./screens/GitLabScreen")),
  });
  const crowdStrikeFalconRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["crowdstrike-falcon"],
    validateSearch: searchParams(),
    ...screenOptions("crowdstrike-falcon", () => import("./screens/CrowdStrikeFalconScreen")),
  });
  const microsoftDefenderEndpointRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["microsoft-defender-endpoint"],
    validateSearch: searchParams(),
    ...screenOptions("microsoft-defender-endpoint", () => import("./screens/MicrosoftDefenderEndpointScreen")),
  });
  const datadogRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.datadog,
    validateSearch: searchParams(),
    ...screenOptions("datadog", () => import("./screens/DatadogScreen")),
  });
  const knowBe4Route = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.knowbe4,
    validateSearch: searchParams(),
    ...screenOptions("knowbe4", () => import("./screens/KnowBe4Screen")),
  });
  const onePasswordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.onepassword,
    validateSearch: searchParams(),
    ...screenOptions("onepassword", () => import("./screens/OnePasswordScreen")),
  });
  const pagerDutyRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.pagerduty,
    validateSearch: searchParams(),
    ...screenOptions("pagerduty", () => import("./screens/PagerDutyScreen")),
  });
  const bamboohrRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.bamboohr,
    validateSearch: searchParams(),
    ...screenOptions("bamboohr", () => import("./screens/BambooHRScreen")),
  });
  const deelRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.deel,
    validateSearch: searchParams(),
    ...screenOptions("deel", () => import("./screens/DeelScreen")),
  });
  const jiraRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.jira,
    validateSearch: searchParams(),
    ...screenOptions("jira", () => import("./screens/JiraScreen")),
  });
  const linearRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.linear,
    validateSearch: searchParams(),
    ...screenOptions("linear", () => import("./screens/LinearScreen")),
  });
  const snykRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.snyk,
    validateSearch: searchParams(),
    ...screenOptions("snyk", () => import("./screens/SnykScreen")),
  });
  const fleetRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.fleet,
    validateSearch: searchParams(),
    ...screenOptions("fleet", () => import("./screens/FleetScreen")),
  });
  const personioRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.personio,
    validateSearch: searchParams(),
    ...screenOptions("personio", () => import("./screens/PersonioScreen")),
  });
  const auth0Route = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.auth0,
    validateSearch: searchParams(),
    ...screenOptions("auth0", () => import("./screens/Auth0Screen")),
  });
  const tailscaleRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.tailscale,
    validateSearch: searchParams(),
    ...screenOptions("tailscale", () => import("./screens/TailscaleScreen")),
  });
  const sentineloneRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.sentinelone,
    validateSearch: searchParams(),
    ...screenOptions("sentinelone", () => import("./screens/SentinelOneScreen")),
  });
  const ociRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.oci,
    validateSearch: searchParams(),
    ...screenOptions("oci", () => import("./screens/OciScreen")),
  });
  const anthropicRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.anthropic,
    validateSearch: searchParams(),
    ...screenOptions("anthropic", () => import("./screens/AnthropicScreen")),
  });
  const openaiRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.openai,
    validateSearch: searchParams(),
    ...screenOptions("openai", () => import("./screens/OpenaiScreen")),
  });
  const clerkRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.clerk,
    validateSearch: searchParams(),
    ...screenOptions("clerk", () => import("./screens/ClerkScreen")),
  });
  const dopplerRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.doppler,
    validateSearch: searchParams(),
    ...screenOptions("doppler", () => import("./screens/DopplerScreen")),
  });
  const kubernetesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.kubernetes,
    validateSearch: searchParams(),
    ...screenOptions("kubernetes", () => import("./screens/KubernetesScreen")),
  });
  const sentryRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.sentry,
    validateSearch: searchParams(),
    ...screenOptions("sentry", () => import("./screens/SentryScreen")),
  });
  const posthogRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.posthog,
    validateSearch: searchParams(),
    ...screenOptions("posthog", () => import("./screens/PosthogScreen")),
  });
  const notionRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.notion,
    validateSearch: searchParams(),
    ...screenOptions("notion", () => import("./screens/NotionScreen")),
  });
  const confluenceRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.confluence,
    validateSearch: searchParams(),
    ...screenOptions("confluence", () => import("./screens/ConfluenceScreen")),
  });
  const zendeskRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.zendesk,
    validateSearch: searchParams(),
    ...screenOptions("zendesk", () => import("./screens/ZendeskScreen")),
  });
  const sophosCentralRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["sophos-central"],
    validateSearch: searchParams(),
    ...screenOptions("sophos-central", () => import("./screens/SophosCentralScreen")),
  });
  const snowflakeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.snowflake,
    validateSearch: searchParams(),
    ...screenOptions("snowflake", () => import("./screens/SnowflakeScreen")),
  });
  const tenableVmRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["tenable-vm"],
    validateSearch: searchParams(),
    ...screenOptions("tenable-vm", () => import("./screens/TenableVmScreen")),
  });
  const qualysVmdrRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["qualys-vmdr"],
    validateSearch: searchParams(),
    ...screenOptions("qualys-vmdr", () => import("./screens/QualysVmdrScreen")),
  });
  const peopleJoinsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["people-joins"],
    validateSearch: searchParams(),
    ...screenOptions("people-joins", () => import("./screens/PeopleJoinsScreen")),
  });
  const setupCheckRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["setup-check"],
    validateSearch: searchParams("peek", "section"),
    ...screenOptions("setup-check", () => import("./screens/SetupCheckScreen")),
  });
  const migrationsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.migrations,
    validateSearch: searchParams("new", "import"),
    ...screenOptions("migrations", () => import("./screens/MigrationsScreen")),
  });
  const connectorsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.connectors,
    validateSearch: searchParams("q", "status", "category", "mode", "catalogueQ", "catalogueCategory"),
    ...screenOptions("connectors", () => import("./screens/ConnectorsScreen")),
  });
  const notificationsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.notifications,
    validateSearch: searchParams("status", "after", "q", "destination"),
    ...screenOptions("notifications", () => import("./screens/NotificationsScreen")),
  });
  const testsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.tests,
    validateSearch: searchParams("rule", "custom", "q", "provider", "status", "framework", "show", "owner", "sort", "group", "hide", "page", "peek", "tab"),
    ...screenOptions("tests", () => import("./screens/TestsScreen")),
  });
  const prowlerScansRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["prowler-scans"],
    validateSearch: searchParams("after", "page", "tab"),
    ...screenOptions("prowler-scans", () => import("./screens/ProwlerScansScreen")),
  });
  const taskSyncRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["task-sync"],
    validateSearch: searchParams("provider"),
    ...screenOptions("task-sync", () => import("./screens/TaskSyncScreen")),
  });
  const prowlerScanRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths["prowler-scans"]}/$scanId`,
    validateSearch: searchParams(
      "checkId",
      "region",
      "service",
      "verdict",
      "suppressed",
      "controlId",
      "after",
      "finding",
      "framework",
      "suggestionStatus",
      "suggestionsAfter",
      "from",
    ),
    ...screenOptions("prowler-scans", () => import("./screens/ProwlerScanRecordScreen")),
  });
  const connectorCoverageRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["connector-coverage"],
    validateSearch: searchParams("connector", "peek"),
    ...screenOptions("connector-coverage", () => import("./screens/ConnectorCoverageScreen")),
  });
  const assetsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.assets,
    validateSearch: searchParams("q", "kind", "source", "state", "attention", "page", "new"),
    ...screenOptions("assets", () => import("./screens/AssetsScreen")),
  });
  const assetRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.assets}/$assetId`,
    validateSearch: searchParams("tab", "from"),
    ...screenOptions("assets", () => import("./screens/AssetRecordScreen")),
  });
  const cookieBannerRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["cookie-banner"],
    validateSearch: searchParams("tab"),
    ...screenOptions("cookie-banner", () => import("./screens/CookieBannerScreen")),
  });
  const dpiaAssessmentsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["dpias"],
    validateSearch: searchParams("record", "peek", "page", "history", "engagement"),
    ...screenOptions("dpias", () => import("./screens/DpiasScreen")),
  });
  const transferAssessmentsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["transfer-assessments"],
    validateSearch: searchParams("record", "peek", "page", "history", "engagement"),
    ...screenOptions("transfer-assessments", () => import("./screens/TransferAssessmentsScreen")),
  });
  const processingActivitiesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["processing-activities"],
    validateSearch: searchParams(
      "q",
      "role",
      "status",
      "reviewState",
      "dpiaStatus",
      "missingLegalBasis",
      "missingRetention",
      "before",
      "page",
      "peek",
      "new",
    ),
    ...screenOptions("processing-activities", () => import("./screens/ProcessingActivitiesScreen")),
  });
  const processingActivityRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths["processing-activities"]}/$activityId`,
    validateSearch: searchParams("tab", "from"),
    ...screenOptions("processing-activities", () => import("./screens/ProcessingActivityRecordScreen")),
  });
  const dataSubjectRequestsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["data-subject-requests"],
    validateSearch: searchParams(
      "q",
      "queueState",
      "requestType",
      "verificationStatus",
      "outcome",
      "before",
      "peek",
      "request",
      "tab",
      "new",
    ),
    ...screenOptions("data-subject-requests", () => import("./screens/DataSubjectRequestsScreen")),
  });
  const vulnerabilitiesRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths.vulnerabilities,
    validateSearch: searchParams(
      "q",
      "status",
      "severity",
      "source",
      "timeliness",
      "scopeId",
      "ownerMemberId",
      "foundFrom",
      "foundTo",
      "sort", "group", "hide",
      "before",
      "page",
      "peek",
    ),
    ...screenOptions("vulnerabilities", () => import("./screens/VulnerabilitiesScreen")),
  });
  const vulnerabilityRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: `${viewPaths.vulnerabilities}/$vulnerabilityId`,
    validateSearch: searchParams("tab", "from"),
    ...screenOptions("vulnerabilities", () => import("./screens/VulnerabilityRecordScreen")),
  });
  const trustCenterRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: viewPaths["trust-center"],
    validateSearch: searchParams("document", "status", "section", "q"),
    ...screenOptions("trust-center", () => import("./screens/TrustCenterScreen")),
  });
  // Legacy moved paths: every bookmark and email link redirects with `replace: true`, preserving query params and hash.
  const legacySetupCheckRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/setup-check",
    beforeLoad: ({ location }) => {
      const params = new URLSearchParams(location.searchStr);
      params.set("view", "setup-check");
      throw redirect({ href: legacyViewHref(params.toString()) + hashSuffix(location.hash), replace: true });
    },
  });
  const legacyMembersRoute = legacyRedirectRoute("/members", viewPaths.members);
  const legacyApiTokensRoute = legacyRedirectRoute("/tokens", viewPaths["api-tokens"]);
  const legacyNotificationsRoute = legacyRedirectRoute("/notifications", viewPaths.notifications);
  const legacyProgramScopeRoute = legacyRedirectRoute("/program-scope", viewPaths["program-scope"]);
  const legacyEvidenceRetentionRoute = legacyRedirectRoute("/evidence-retention", viewPaths["evidence-retention"]);
  const legacyActivityRoute = legacyRedirectRoute("/activity", viewPaths.activity);
  const legacyMigrationsRoute = legacyRedirectRoute("/migrations", viewPaths.migrations);
  const legacyConnectorCoverageRoute = legacyRedirectRoute("/connector-coverage", viewPaths["connector-coverage"]);
  const legacyProwlerScansRoute = legacyRedirectRoute("/prowler-scans", viewPaths["prowler-scans"]);
  const legacyProwlerScanRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/prowler-scans/$scanId",
    beforeLoad: ({ params, location }) => {
      throw redirect({
        href: `${viewPaths["prowler-scans"]}/${encodeURIComponent(params.scanId)}${location.searchStr}${hashSuffix(location.hash)}`,
        replace: true,
      });
    },
  });
  const legacyDataSubjectRequestsRoute = legacyRedirectRoute("/data-subject-requests", viewPaths["data-subject-requests"]);
  const legacyProcessingActivitiesRoute = legacyRedirectRoute("/processing-activities", viewPaths["processing-activities"]);
  const legacyProcessingActivityRecordRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/processing-activities/$activityId",
    beforeLoad: ({ params, location }) => {
      throw redirect({
        href: `${viewPaths["processing-activities"]}/${encodeURIComponent(params.activityId)}${location.searchStr}${hashSuffix(location.hash)}`,
        replace: true,
      });
    },
  });
  const legacyAuditEngagementsRoute = legacyRedirectRoute("/audit-engagements", viewPaths.engagements);
  const legacyInternalAuditsRoute = legacyRedirectRoute("/internal-audits", viewPaths["internal-audits"]);
  const legacyExternalFindingsRoute = legacyRedirectRoute("/external-findings", viewPaths.findings);

  const publicTrustCenterRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: publicTrustCenterPath,
    component: lazyRouteComponent(() => import("./screens/PublicTrustCenterScreen").catch((cause: unknown) => {
      throw new Error("The public Trust Center could not be loaded", { cause });
    })),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <PublicTrustCenterPending />
      </LazyRoutePending>
    ),
    errorComponent: PublicTrustCenterRouteError,
  });
  const publicTrustCenterAccessRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: publicTrustCenterAccessPath,
    component: lazyRouteComponent(() => import("./screens/PublicTrustCenterAccessScreen").catch((cause: unknown) => {
      throw new Error("The shared Trust Center documents could not be loaded", { cause });
    })),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <PublicTrustCenterPending />
      </LazyRoutePending>
    ),
    errorComponent: PublicTrustCenterRouteError,
  });
  const signupRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: signupPath,
    validateSearch: searchParams(),
    component: lazyRouteComponent(() => import("./screens/SignupScreen")),
  });
  const unsubscribeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: unsubscribePath,
    validateSearch: searchParams("token"),
    component: lazyRouteComponent(() => import("./screens/UnsubscribeScreen").catch((cause: unknown) => {
      throw new Error("The unsubscribe page could not be loaded", { cause });
    })),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <PublicTrustCenterPending />
      </LazyRoutePending>
    ),
  });
  const unknownPathRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "$",
    beforeLoad: ({ location }) => {
      if (isKnownLegacyViewSearch(location.searchStr)) {
        throw redirect({
          href: `${legacyViewHref(location.searchStr)}${hashSuffix(location.hash)}`,
          replace: true,
        });
      }
    },
    component: () => null,
  });

  const router = createRouter({
    routeTree: rootRoute.addChildren([
      legacyRedirectRoute("/risks", viewPaths["risk-register"]),
      legacyRedirectRoute("/policy", viewPaths.policies),
      legacyRedirectRoute("/vendor", viewPaths.vendors),
      homeRoute,
      overviewRoute,
      inboxRoute,
      settingsRoute,
      settingsAccountRoute,
      privacyRoute,
      auditsRoute,
      evidenceRoute,
      evidenceRetentionRoute,
      engagementsRoute,
      findingsRoute,
      internalAuditsRoute,
      correctiveActionsRoute,
      legacyAccessReviewsRoute,
      accessReviewsRoute,
      questionnairesRoute,
      trendsRoute,
      soc2DocumentsRoute,
      controlsRoute,
      controlRecordRoute,
      programScopeRoute,
      responsibilitiesRoute,
      programProfileRoute,
      governanceRegistersRoute,
      riskRegisterRoute,
      peopleRoute,
      incidentsRoute,
      incidentDetailRoute,
      applicabilityRoute,
      policiesRoute,
      policyRecordRoute,
      assignedPoliciesRoute,
      membersRoute,
      scimRoute,
      apiTokensRoute,
      aiAssistantsRoute,
      activityRoute,
      githubRoute,
      myWorkRoute,
      vendorsRoute,
      changesRoute,
      changeDetailRoute,
      frameworksRoute,
      iso27001IsmsRoute,
      hipaaRiskAssessmentRoute,
      hipaaRiskAssessmentRecordRoute,
      googleWorkspaceRoute,
      googleCloudRoute,
      slackRoute,
      emailDomainsRoute,
      azureRoute,
      awsRoute,
      entraRoute,
      oktaRoute,
      ripplingRoute,
      jumpcloudRoute,
      supabaseRoute,
      vercelRoute,
      cloudflareRoute,
      netlifyRoute,
      renderRoute,
      digitaloceanRoute,
      mongodbAtlasRoute,
      intuneRoute,
      jamfProRoute,
      kandjiRoute,
      azureDevOpsRoute,
      bitbucketRoute,
      gitlabRoute,
      crowdStrikeFalconRoute,
      microsoftDefenderEndpointRoute,
      datadogRoute,
      knowBe4Route,
      onePasswordRoute,
      pagerDutyRoute,
      bamboohrRoute,
      deelRoute,
      jiraRoute,
      linearRoute,
      snykRoute,
      fleetRoute,
      personioRoute,
      auth0Route,
      tailscaleRoute,
      sentineloneRoute,
      ociRoute,
      anthropicRoute,
      openaiRoute,
      clerkRoute,
      dopplerRoute,
      kubernetesRoute,
      sentryRoute,
      posthogRoute,
      notionRoute,
      confluenceRoute,
      zendeskRoute,
      sophosCentralRoute,
      snowflakeRoute,
      tenableVmRoute,
      qualysVmdrRoute,
      peopleJoinsRoute,
      setupCheckRoute,
      migrationsRoute,
      connectorsRoute,
      notificationsRoute,
      testsRoute,
      prowlerScansRoute,
      taskSyncRoute,
      prowlerScanRecordRoute,
      connectorCoverageRoute,
      assetsRoute,
      assetRecordRoute,
      cookieBannerRoute,
      dpiaAssessmentsRoute,
      transferAssessmentsRoute,
      processingActivitiesRoute,
      processingActivityRecordRoute,
      dataSubjectRequestsRoute,
      vulnerabilitiesRoute,
      vulnerabilityRecordRoute,
      trustCenterRoute,
      legacySetupCheckRoute,
      legacyMembersRoute,
      legacyApiTokensRoute,
      legacyNotificationsRoute,
      legacyProgramScopeRoute,
      legacyEvidenceRetentionRoute,
      legacyActivityRoute,
      legacyMigrationsRoute,
      legacyConnectorCoverageRoute,
      legacyProwlerScansRoute,
      legacyProwlerScanRecordRoute,
      legacyDataSubjectRequestsRoute,
      legacyProcessingActivitiesRoute,
      legacyProcessingActivityRecordRoute,
      legacyAuditEngagementsRoute,
      legacyInternalAuditsRoute,
      legacyExternalFindingsRoute,
      publicTrustCenterRoute,
      publicTrustCenterAccessRoute,
      signupRoute,
      unsubscribeRoute,
      unknownPathRoute,
    ]),
    context: { session: {} },
    parseSearch: parseUrlSearch,
    stringifySearch: stringifyUrlSearch,
  });
  const markRouteLoaded = (routeId: string) => {
    loadedScreenRouteIds.add(routeId);
    const route = router.routesById[routeId as keyof typeof router.routesById];
    if (route && route.options.pendingMs === 0) {
      route.options.pendingMs = undefined;
      route.options.pendingMinMs = undefined;
    }
  };
  for (const routeId of loadedScreenRouteIds) markRouteLoaded(routeId);
  router.subscribe("onResolved", () => {
    const lastMatch = router.state.matches[router.state.matches.length - 1];
    if (lastMatch && lastMatch.status === "success") {
      markRouteLoaded(lastMatch.routeId);
    }
  });
  installWorkspaceScrollRestoration(router);
  // Settings opens over the page the person was on: note that page before the router leaves it.
  router.subscribe("onBeforeNavigate", ({ fromLocation, toLocation }) => {
    notePageBehindNavigation(fromLocation, toLocation);
  });
  return router;
}

export type WorkspaceRouter = ReturnType<typeof createWorkspaceRouter>;

/** A route match its access check refused. */
function refusedByAccessCheck(match: { status: string; error: unknown }): boolean {
  return match.status === "error" && match.error instanceof ViewRestrictedError;
}

/**
 * Keeps the routes' access check on the session the shell verified. Routes check it on their
 * next navigation, and a route refused under the previous session checks the new one at once, so
 * a role that now reaches the view opens it; the shell itself withholds a restricted view as soon
 * as the session changes.
 */
export function useRouteSessionAccess(access: WorkspaceAccess | undefined) {
  const router = useRouter();
  useEffect(() => {
    router.options.context.session.access = access;
    if (router.state.matches.some(refusedByAccessCheck)) {
      void router.invalidate({ filter: refusedByAccessCheck });
    }
  }, [access, router]);
}

declare module "@tanstack/react-router" {
  interface Register {
    router: WorkspaceRouter;
  }
}
