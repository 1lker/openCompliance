import { AppShell } from "@astryxdesign/core/AppShell";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type Ref } from "react";
import { ApiError, loadChecks, loadSession, type Check, type Evidence, type WorkspaceAccess } from "./api";
import { AppearanceMenu, useAppearance } from "./appearance";
import { EvidenceSession, EvidenceSignIn } from "./EvidenceAccess";
import GitHubConnection from "./GitHubConnection";
import GitHubSchedule from "./GitHubSchedule";
import Roadmap from "./Roadmap";
import WorkspaceOverview, { CheckResult, CheckTimestamp, evidenceHref } from "./WorkspaceOverview";

const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
} as const;

type WorkspaceState =
  | { kind: "loading" }
  | { kind: "ready"; evidence: Evidence }
  | { kind: "sign_in" }
  | { kind: "denied" }
  | { kind: "error" };

function focusNarrowDetail(heading: HTMLHeadingElement | null) {
  if (!window.matchMedia("(min-width: 48rem)").matches) heading?.focus();
}

function CheckTable({
  checks,
  selectedId,
  selectedButtonRef,
  onSelect,
}: {
  checks: Check[];
  selectedId: string;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (check: Check) => void;
}) {
  return (
    <VStack as="section" gap={3} aria-labelledby="checks-heading">
      <Heading level={2} id="checks-heading">Checks</Heading>
      <Table
        aria-labelledby="checks-heading"
        data={checks}
        idKey="id"
        density="compact"
        columns={[
          {
            key: "title",
            header: "Check",
            width: proportional(1, { minWidth: 112 }),
            renderCell: (check) => (
              <Button
                aria-current={check.id === selectedId || undefined}
                aria-controls="check-detail"
                label={`${check.title} ${check.repository}`}
                variant={check.id === selectedId ? "secondary" : "ghost"}
                width="100%"
                className="check-trigger"
                ref={check.id === selectedId ? selectedButtonRef : undefined}
                onClick={() => onSelect(check)}
              >
                <Text
                  type="label"
                  weight="semibold"
                  color={check.id === selectedId ? "accent" : "primary"}
                  display="block"
                >
                  {check.title}
                </Text>{" "}
                <Text
                  type="supporting"
                  color={check.id === selectedId ? "primary" : "secondary"}
                  display="block"
                >
                  {check.repository}
                </Text>
              </Button>
            ),
          },
          {
            key: "status",
            header: "Status",
            width: pixel(168),
            renderCell: (check) => <CheckResult status={check.status} />,
          },
        ]}
      />
    </VStack>
  );
}

function CheckDetail({
  check,
  headingRef,
  onBack,
}: {
  check: Check;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
}) {
  return (
    <VStack as="article" id="check-detail" aria-labelledby="selected-check" gap={6}>
      <VStack as="header" gap={2}>
        <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
          {check.title}
        </Heading>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <CheckResult status={check.status} />
          <Code color="secondary">{check.id}</Code>
        </HStack>
        <Text as="p" color="secondary">{check.description}</Text>
        <Button
          label="Back to checks"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="back-to-checks"
          onClick={onBack}
        />
      </VStack>

      <MetadataList label={{ position: "top" }} orientation="horizontal">
        <MetadataListItem label="Repository"><Code>{check.repository}</Code></MetadataListItem>
        <MetadataListItem label="Checked"><CheckTimestamp value={check.checkedAt} /></MetadataListItem>
      </MetadataList>

      <Divider />

      <VStack as="section" gap={2} aria-labelledby="rule-heading">
        <Heading level={3} id="rule-heading">Rule</Heading>
        <Text as="p">{check.rule}</Text>
      </VStack>

      <VStack as="section" gap={2} aria-labelledby="observation-heading">
        <Heading level={3} id="observation-heading">Observations</Heading>
        {check.observations.length ? (
          <List density="compact" hasDividers edge="flush" listStyle="decimal">
            {check.observations.map((observation) => (
              <ListItem
                key={observation.id}
                label={<Text type="label" weight="semibold">{observation.label}</Text>}
                description={
                  <VStack as="span" gap={1}>
                    <Text color="secondary">
                      <span className="observation-detail">{observation.detail}</span>
                    </Text>
                    <Text type="supporting" color="secondary">
                      <CheckTimestamp value={observation.recordedAt} />
                    </Text>
                    <Text type="supporting">
                      <Text type="supporting" weight="semibold">Source</Text>{" "}
                      <bdi>{observation.source}</bdi>
                    </Text>
                  </VStack>
                }
              />
            ))}
          </List>
        ) : (
          <Text as="p" color="secondary">No observations were recorded for this check.</Text>
        )}
      </VStack>
    </VStack>
  );
}

function EvidenceWorkspace({
  checks,
  initialCheck,
  openDetail,
  access,
  refresh,
}: {
  checks: Check[];
  initialCheck: Check;
  openDetail: boolean;
  access?: WorkspaceAccess;
  refresh: () => void;
}) {
  const [check, setCheck] = useState(initialCheck);
  const focusOnMount = useRef(openDetail);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (focusOnMount.current) focusNarrowDetail(headingRef.current);
  }, []);

  return (
    <>
      {access && (
        <EvidenceSession
          access={access}
          checkId={check.id}
          bundleAvailable={check.bundleAvailable === true}
          onEnd={refresh}
        />
      )}
      <div className="evidence-layout">
        <CheckTable
          checks={checks}
          selectedId={check.id}
          selectedButtonRef={selectedButtonRef}
          onSelect={(selected) => {
            setCheck(selected);
            window.history.replaceState(null, "", evidenceHref(selected.id));
            window.requestAnimationFrame(() => focusNarrowDetail(headingRef.current));
          }}
        />
        <CheckDetail
          check={check}
          headingRef={headingRef}
          onBack={() => selectedButtonRef.current?.focus()}
        />
      </div>
    </>
  );
}

function accessFailure(error: unknown): WorkspaceState {
  if (error instanceof ApiError && error.status === 401) return { kind: "sign_in" };
  if (error instanceof ApiError && error.status === 403) return { kind: "denied" };
  return { kind: "error" };
}

function CheckWorkspace({ view }: { view: "overview" | "evidence" }) {
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const refresh = useCallback(() => {
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }, []);
  const onScheduleAccessChange = useCallback((error?: ApiError) => {
    if (error) setState(accessFailure(error));
    else refresh();
  }, [refresh]);

  useEffect(() => {
    const controller = new AbortController();

    void loadChecks(controller.signal).then(
      (evidence) => {
        if (!controller.signal.aborted) setState({ kind: "ready", evidence });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setState(accessFailure(error));
      },
    );

    return () => controller.abort();
  }, [attempt]);

  const activeAccess = state.kind === "ready" ? state.evidence.access : undefined;
  useEffect(() => {
    if (!activeAccess) return;
    const controller = new AbortController();
    let checking = false;

    async function revalidate() {
      if (checking) return;
      checking = true;
      try {
        const access = await loadSession(AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]));
        if (!controller.signal.aborted && activeAccess
          && (access.workspaceId !== activeAccess.workspaceId || access.memberId !== activeAccess.memberId
            || access.role !== activeAccess.role)) refresh();
      } catch (error) {
        if (!controller.signal.aborted) setState(accessFailure(error));
      } finally {
        checking = false;
      }
    }

    const onFocus = () => void revalidate();
    const onVisible = () => {
      if (!document.hidden) onFocus();
    };
    const interval = window.setInterval(onFocus, 15_000);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      controller.abort();
      window.clearInterval(interval);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [activeAccess, refresh]);

  if (state.kind === "loading") {
    return (
      <HStack justify="center" paddingBlock={8}>
        <Spinner label={view === "evidence" ? "Loading evidence" : "Loading workspace overview"} />
      </HStack>
    );
  }

  if (state.kind === "sign_in") return <EvidenceSignIn onSuccess={refresh} />;

  if (state.kind === "denied") {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Evidence access unavailable</Heading>}
        description="You do not have permission to view these checks."
      />
    );
  }

  if (state.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load evidence</Heading>}
        description="The checks could not be retrieved. Try again."
        endContent={<Button label="Retry" onClick={refresh} />}
      />
    );
  }

  const { checks, access } = state.evidence;
  const first = checks[0];
  const session = access && <EvidenceSession access={access} onEnd={refresh} />;
  const requestedCheckId = new URLSearchParams(window.location.search).get("check");
  const requested = checks.find((entry) => entry.id === requestedCheckId);

  if (view === "evidence" && requestedCheckId !== null && !requested) {
    return (
      <>
        {session}
        <EmptyState
          title="Check unavailable"
          description="This check could not be found in the current workspace."
          headingLevel={2}
          actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
        />
      </>
    );
  }

  if (!first || view === "overview") {
    return (
      <>
        {session}
        {first ? <WorkspaceOverview checks={checks} /> : (
          <EmptyState
            title="No checks yet"
            description="Recorded check results will appear here."
            headingLevel={2}
          />
        )}
        {view === "overview" && access?.role === "operator" && (
          <GitHubSchedule
            key={JSON.stringify([access.workspaceId, access.memberId])}
            access={access}
            onAccessChange={onScheduleAccessChange}
          />
        )}
      </>
    );
  }

  return (
    <EvidenceWorkspace
      checks={checks}
      initialCheck={requested ?? first}
      openDetail={requested !== undefined}
      access={access ?? undefined}
      refresh={refresh}
    />
  );
}

export default function App() {
  const { appearance, setAppearance, theme } = useAppearance();
  const [params] = useState(() => new URLSearchParams(window.location.search));
  const requestedView = params.get("view");
  const view = requestedView === "evidence" || requestedView === "roadmap" || requestedView === "github"
    ? requestedView
    : "overview";

  return (
    <Theme theme={theme} mode={appearance.mode}>
      <AppShell
        height="auto"
        variant="section"
        mobileNav={false}
        topNav={
          <TopNav
            className="evidence-topbar"
            heading={<TopNavHeading heading="Open Compliance" />}
            centerContent={
              <HStack gap={1} wrap="wrap" justify="center" className="workspace-nav-links">
                {Object.values(views).map(({ label, href }) => (
                  <TopNavItem
                    key={href}
                    label={label}
                    href={href}
                    isSelected={view !== "github" && views[view].href === href}
                  />
                ))}
              </HStack>
            }
            endContent={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}
          />
        }
      >
        <VStack gap={6} className="evidence-page">
          <Heading level={1}>{view === "github" ? "GitHub connection" : views[view].label}</Heading>
          <Divider />
          {view === "github" ? (
            <>
              <Link href={views.evidence.href} hasUnderline>Back to evidence</Link>
              <GitHubConnection />
            </>
          ) : view === "roadmap" ? <Roadmap /> : <CheckWorkspace view={view} />}
        </VStack>
      </AppShell>
    </Theme>
  );
}
