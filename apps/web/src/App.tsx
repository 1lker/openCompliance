import { AppShell } from "@astryxdesign/core/AppShell";
import { Badge } from "@astryxdesign/core/Badge";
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
import { useCallback, useEffect, useRef, useState, type Ref } from "react";
import { ApiError, loadChecks, loadSession, type Check, type CheckStatus, type Evidence } from "./api";
import { EvidenceSession, EvidenceSignIn } from "./EvidenceAccess";
import { AppearanceMenu, useAppearance } from "./appearance";
import Roadmap from "./Roadmap";

const results = {
  passed: { label: "Passed", icon: "check" },
  failed: { label: "Failed", icon: "close" },
  insufficient_evidence: { label: "Insufficient evidence", icon: "warning" },
} as const satisfies Record<CheckStatus, { label: string; icon: string }>;

const dateFormatter = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
  timeZone: "UTC",
  timeZoneName: "short",
});

type WorkspaceState =
  | { kind: "loading" }
  | { kind: "ready"; evidence: Evidence }
  | { kind: "sign_in" }
  | { kind: "denied" }
  | { kind: "error" };

function Timestamp({ value }: { value: string }) {
  const date = new Date(value);
  const fraction = value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1];
  const text = fraction
    ? dateFormatter.formatToParts(date).map((part) =>
        part.type === "second" ? `${part.value}.${fraction}` : part.value,
      ).join("")
    : dateFormatter.format(date);

  return <time dateTime={value}>{text}</time>;
}

function Result({ status }: { status: CheckStatus }) {
  const { label, icon } = results[status];
  return (
    <Badge
      className="result-badge"
      icon={<Icon icon={icon} />}
      label={<span className="result-label">{label}</span>}
    />
  );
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
  onSelect: (id: string) => void;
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
                onClick={() => onSelect(check.id)}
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
            renderCell: (check) => <Result status={check.status} />,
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
          <Result status={check.status} />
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
        <MetadataListItem label="Checked"><Timestamp value={check.checkedAt} /></MetadataListItem>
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
                      <Timestamp value={observation.recordedAt} />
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

function accessFailure(error: unknown): WorkspaceState {
  if (error instanceof ApiError && error.status === 401) return { kind: "sign_in" };
  if (error instanceof ApiError && error.status === 403) return { kind: "denied" };
  return { kind: "error" };
}

function EvidenceWorkspace() {
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [selectedId, setSelectedId] = useState<string>();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);

  const refresh = useCallback(() => {
    setSelectedId(undefined);
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }, []);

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
        <Spinner label="Loading evidence" />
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
        endContent={
          <Button label="Retry" onClick={refresh} />
        }
      />
    );
  }

  const { checks, access } = state.evidence;
  const check = checks.find((entry) => entry.id === selectedId) ?? checks[0];

  return (
    <>
      {access && <EvidenceSession access={access} checkId={check?.id} onEnd={refresh} />}
      {check ? (
        <div className="evidence-layout">
          <CheckTable
            checks={checks}
            selectedId={check.id}
            selectedButtonRef={selectedButtonRef}
            onSelect={(id) => {
              setSelectedId(id);
              if (!window.matchMedia("(min-width: 48rem)").matches) {
                window.requestAnimationFrame(() => headingRef.current?.focus());
              }
            }}
          />
          <CheckDetail
            check={check}
            headingRef={headingRef}
            onBack={() => selectedButtonRef.current?.focus()}
          />
        </div>
      ) : (
        <EmptyState
          title="No checks yet"
          description="Recorded check results will appear here."
          headingLevel={2}
        />
      )}
    </>
  );
}

export default function App() {
  const { appearance, setAppearance, theme } = useAppearance();
  const isRoadmap = new URLSearchParams(window.location.search).get("view") === "roadmap";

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
              <>
                <TopNavItem label="Evidence" href="/" isSelected={!isRoadmap} />
                <TopNavItem label="Roadmap" href="/?view=roadmap" isSelected={isRoadmap} />
              </>
            }
            endContent={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}
          />
        }
      >
        <VStack gap={6} className="evidence-page">
          <Heading level={1}>{isRoadmap ? "Roadmap" : "Evidence"}</Heading>
          <Divider />
          {isRoadmap ? <Roadmap /> : <EvidenceWorkspace />}
        </VStack>
      </AppShell>
    </Theme>
  );
}
