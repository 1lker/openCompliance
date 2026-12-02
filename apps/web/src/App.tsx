import { AppShell } from "@astryxdesign/core/AppShell";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type Ref } from "react";
import { ApiError, loadChecks, type Check } from "./api";
import { AppearanceMenu, useAppearance } from "./appearance";
import Roadmap from "./Roadmap";
import WorkspaceOverview, { CheckResult, CheckTimestamp, evidenceHref } from "./WorkspaceOverview";

const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
} as const;

type WorkspaceState =
  | { kind: "loading" }
  | { kind: "ready"; checks: Check[] }
  | { kind: "denied"; status: 401 | 403 }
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
}: {
  checks: Check[];
  initialCheck: Check;
  openDetail: boolean;
}) {
  const [check, setCheck] = useState(initialCheck);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (openDetail) focusNarrowDetail(headingRef.current);
  }, [openDetail]);

  return (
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
  );
}

function CheckWorkspace({
  view,
  requestedCheckId,
}: {
  view: "overview" | "evidence";
  requestedCheckId: string | null;
}) {
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    void loadChecks(controller.signal).then(
      (checks) => {
        if (!controller.signal.aborted) setState({ kind: "ready", checks });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          setState({ kind: "denied", status: error.status });
        } else {
          setState({ kind: "error" });
        }
      },
    );

    return () => controller.abort();
  }, [attempt]);

  if (state.kind === "loading") {
    return (
      <HStack justify="center" paddingBlock={8}>
        <Spinner label={view === "evidence" ? "Loading evidence" : "Loading workspace overview"} />
      </HStack>
    );
  }

  if (state.kind === "denied") {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Evidence access unavailable</Heading>}
        description={state.status === 403
          ? "You do not have permission to view these checks."
          : "Sign in to the host to view these checks."}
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
        endContent={
          <Button label="Retry" onClick={() => {
            setState({ kind: "loading" });
            setAttempt((value) => value + 1);
          }} />
        }
      />
    );
  }

  const { checks } = state;
  const first = checks[0];
  const requested = checks.find((entry) => entry.id === requestedCheckId);

  if (view === "evidence" && requestedCheckId !== null && !requested) {
    return (
      <EmptyState
        title="Check unavailable"
        description="This check is unavailable in the current workspace."
        headingLevel={2}
        actions={<Button label="Back to checks" href={views.evidence.href} variant="secondary" />}
      />
    );
  }

  if (!first) {
    return (
      <EmptyState
        title="No checks yet"
        description="Recorded check results will appear here."
        headingLevel={2}
      />
    );
  }

  if (view === "overview") return <WorkspaceOverview checks={checks} />;

  return (
    <EvidenceWorkspace
      checks={checks}
      initialCheck={requested ?? first}
      openDetail={requested !== undefined}
    />
  );
}

export default function App() {
  const { appearance, setAppearance, theme } = useAppearance();
  const [params] = useState(() => new URLSearchParams(window.location.search));
  const requestedView = params.get("view");
  const view = requestedView === "evidence" || requestedView === "roadmap" ? requestedView : "overview";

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
                  <TopNavItem key={href} label={label} href={href} isSelected={views[view].href === href} />
                ))}
              </HStack>
            }
            endContent={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}
          />
        }
      >
        <VStack gap={6} className="evidence-page">
          <Heading level={1}>{views[view].label}</Heading>
          <Divider />
          {view === "roadmap" ? <Roadmap /> : <CheckWorkspace view={view} requestedCheckId={params.get("check")} />}
        </VStack>
      </AppShell>
    </Theme>
  );
}
