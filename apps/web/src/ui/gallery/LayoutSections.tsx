import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { useState } from "react";
import { DateText } from "../DateText";
import { Identifier } from "../Identifier";
import { PageHeader } from "../PageHeader";
import { Person, personFact, type PersonRecord } from "../Person";
import { SortMenu } from "../SortMenu";
import { AsideSection, AsideSections } from "../layout/AsideSection";
import { CountLinks } from "../layout/CountLinks";
import { FactPills } from "../layout/FactPills";
import { Facts } from "../layout/Facts";
import { DateRangeFilter, type DateRangeValue } from "../layout/DateRangeFilter";
import { FilterBar, FilterSelector, NarrowFilters } from "../layout/FilterBar";
import { useIsNarrow } from "../breakpoints";
import { StatTile, TileGrid, WideTile } from "../layout/Grids";
import { InlineFacts } from "../layout/InlineFacts";
import { ItemLines } from "../layout/ItemLines";
import { RegisterTable } from "../layout/RegisterTable";
import { SeverityGrid, SeverityLegend } from "../layout/SeverityGrid";
import type { Severity } from "../layout/SeverityCell";
import { SegmentedBar } from "../SegmentedBar";
import { FoldedRows, ListRow, RowSection, RowSections, RowGoEnd, RowSummary, Rows } from "../layout/Rows";
import { SettingRow, SettingRows } from "../layout/SettingRow";
import { SettingsGroup } from "../layout/SettingsGroup";
import { Timeline, TimelineEntry } from "../layout/TimelineEntry";
import { ViewTabs } from "../layout/ViewTabs";
import { CheckResultBadge, type CheckResult } from "../status/CheckResultBadge";
import { DueText } from "../status/DueText";
import { LifecycleText } from "../status/LifecycleText";
import { Group, Specimen, WideSpecimen } from "./catalogue";

const priya: PersonRecord = { id: "mem_4k2p9", displayName: "Priya Shah", active: true };
const daniel: PersonRecord = { id: "mem_8d1x3", displayName: "Daniel Okafor", active: true };

type ControlRow = {
  id: string;
  code: string;
  title: string;
  owner: PersonRecord | null;
  result: CheckResult;
  due: string;
};

/** Synthetic controls of the example workspace; no real customer data. */
const controls: ControlRow[] = [
  { id: "ctl-1", code: "CC6.1", title: "Logical access is restricted to approved people", owner: priya, result: "passed", due: "2027-01-14" },
  { id: "ctl-2", code: "CC7.2", title: "Security events are monitored and triaged", owner: daniel, result: "failed", due: "2026-11-28" },
  { id: "ctl-3", code: "CC8.1", title: "Changes are reviewed before they reach production", owner: priya, result: "insufficient_evidence", due: "2026-12-22" },
  { id: "ctl-4", code: "A1.2", title: "Backups are restored and tested every quarter", owner: null, result: "not_run", due: "2027-02-01" },
];

const controlColumns: TableColumn<ControlRow>[] = [
  { key: "title", header: "Control", width: proportional(3, { minWidth: 0 }), renderCell: (row) => (
    <ItemLines lead={<Text>{row.title}</Text>} supporting={<Identifier value={row.code} label="control code" />} />
  ) },
  { key: "owner", header: "Owner", width: proportional(1.5, { minWidth: 0 }), renderCell: (row) => <Person person={row.owner} /> },
  { key: "result", header: "Result", width: proportional(1.5, { minWidth: 0 }), renderCell: (row) => <CheckResultBadge result={row.result} /> },
];

const controlNarrowColumns: TableColumn<ControlRow>[] = [
  { key: "title", header: "Control", renderCell: (row) => (
    <ItemLines lead={<Text>{row.title}</Text>} supporting={<CheckResultBadge result={row.result} size="supporting" />} />
  ) },
];

const tabs = [
  { id: "all", label: "All", href: "#gallery-tabs" },
  { id: "mine", label: "Mine", href: "#gallery-tabs" },
  { id: "failing", label: "Failing", href: "#gallery-tabs" },
  { id: "retired", label: "Retired", href: "#gallery-tabs" },
];

type SortKey = "due" | "title" | "result";
const sortOptions = [
  { value: "due" as const, label: "Due date" },
  { value: "title" as const, label: "Title" },
  { value: "result" as const, label: "Result" },
];

/** Page chrome: header, tabs, toolbar, tiles, facts and settings. */
export function PageLayoutGroups() {
  const [tab, setTab] = useState("all");
  const [secondaryTab, setSecondaryTab] = useState("overview");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<SortKey>("due");
  const [ownerFilter, setOwnerFilter] = useState<string | null>(null);
  const [resultFilter, setResultFilter] = useState<string | null>("failed");
  const [scopeFilter, setScopeFilter] = useState<string>("active");
  const [range, setRange] = useState<DateRangeValue>({});
  const narrow = useIsNarrow();
  const activeFilterCount = [scopeFilter !== "active", ownerFilter, resultFilter, range.from || range.to].filter(Boolean).length;
  // A screen folds its facets into `NarrowFilters` below 40rem, as the registers do.
  const facets = (
    <>
      <FilterSelector
        label="Scope"
        isLabelHidden
        options={[{ value: "active", label: "Active controls" }, { value: "all", label: "All controls" }]}
        value={scopeFilter}
        defaultValue="active"
        isViewSwitch
        onChange={(value) => setScopeFilter(value ?? "active")}
      />
      <Selector
        label="Owner"
        isLabelHidden
        placeholder="Owner"
        hasClear
        options={[{ value: "priya", label: "Priya Shah" }, { value: "daniel", label: "Daniel Okafor" }]}
        value={ownerFilter}
        onChange={setOwnerFilter}
      />
      <Selector
        label="Result"
        isLabelHidden
        placeholder="Result"
        hasClear
        options={[{ value: "passed", label: "Passed" }, { value: "failed", label: "Failed" }]}
        value={resultFilter}
        onChange={setResultFilter}
      />
      <DateRangeFilter label="Found" from={range.from} to={range.to} onChange={setRange} />
    </>
  );

  return (
    <>
      <Group id="gallery-page-header" title="Page header">
        <WideSpecimen id="page-header-register" label="Register page: one primary, last">
          <PageHeader
            title="Controls"
            titleSize="section"
            primaryAction={<Button data-create-action="true" label="New control" variant="primary" />}
            secondaryActions={<Button label="Export" variant="secondary" />}
          />
        </WideSpecimen>
        <WideSpecimen id="page-header-record" label="Record page: description and a menu">
          <PageHeader
            title="Changes are reviewed before they reach production"
            titleSize="section"
            secondaryActions={<MoreMenu label="Control actions" alignment="end" items={[{ label: "Retire control", onClick: () => undefined }]} />}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-tabs" title="Tabs">
        <WideSpecimen id="tabs-primary" label="Primary, with a filter at the end">
          <ViewTabs
            label="Control views"
            tabs={tabs}
            currentId={tab}
            onSelect={setTab}
            end={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          />
        </WideSpecimen>
        <WideSpecimen id="tabs-secondary" label="Secondary, inside a record">
          <ViewTabs
            label="Record sections"
            level="secondary"
            tabs={[
              { id: "overview", label: "Overview", href: "#gallery-tabs" },
              { id: "evidence", label: "Evidence", href: "#gallery-tabs", endContent: <Text type="supporting" color="secondary" hasTabularNumbers>4</Text> },
              { id: "history", label: "History", href: "#gallery-tabs" },
            ]}
            currentId={secondaryTab}
            onSelect={setSecondaryTab}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-toolbar" title="Toolbar">
        <WideSpecimen id="toolbar-search-sort" label="Search, count and sort">
          <FilterBar
            label="Filter controls"
            count={<Text type="supporting" color="secondary" hasTabularNumbers>{search ? "1 of 4 controls" : "4 controls"}</Text>}
            endContent={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          >
            <TextInput
              label="Search controls"
              isLabelHidden
              placeholder="Search controls"
              type="search"
              startIcon="search"
              hasClear
              value={search}
              onChange={setSearch}
            />
          </FilterBar>
        </WideSpecimen>
        <WideSpecimen id="toolbar-filters" label="Search, facet filters (one set), a date range, count and sort">
          <FilterBar
            label="Filter controls"
            count={<Text type="supporting" color="secondary" hasTabularNumbers>1 of 4 controls</Text>}
            endContent={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          >
            <TextInput
              label="Search controls"
              isLabelHidden
              placeholder="Search controls"
              type="search"
              startIcon="search"
              hasClear
              value={search}
              onChange={setSearch}
            />
            {narrow ? <NarrowFilters activeCount={activeFilterCount}>{facets}</NarrowFilters> : facets}
          </FilterBar>
        </WideSpecimen>
      </Group>

      <Group id="gallery-tiles" title="Tiles">
        <WideSpecimen id="tiles-grid" label="Stat tiles: a figure with what it counts, a bar of a whole, problem facts only">
          <TileGrid maxColumns={3} aria-label="Readiness">
            <StatTile
              label="SOC 2 readiness"
              value="62%"
              unit="31 of 50 met"
              progress={{ label: "SOC 2 requirements met", value: 31, max: 50 }}
              href="#tiles-grid"
              linkLabel="SOC 2 readiness, 31 of 50 met"
            />
            <StatTile
              label="Data subject requests"
              value={2}
              unit="open"
              facts={["1 past deadline", "1 due soon"]}
              href="#tiles-grid"
              linkLabel="Data subject requests, 2 open, 1 past deadline"
            />
            <StatTile label="Personal data breaches" value={<Text color="secondary">Nothing recorded</Text>} />
          </TileGrid>
        </WideSpecimen>
        <WideSpecimen id="tiles-wide" label="Wide tile: one fact across the row">
          <TileGrid aria-label="Next audit">
            <WideTile label="Next audit" value={<DateText value="2027-03-01" />} facts={["SOC 2 Type II"]} />
          </TileGrid>
        </WideSpecimen>
        <WideSpecimen id="tiles-segmented" label="Segmented bar: one whole in parts, the rest of the total as track">
          <SegmentedBar
            total={33}
            tone="solid"
            segments={[
              { label: "With a complete test run", count: 12, variant: "accent" },
              { label: "Automated, run incomplete", count: 4, variant: "warning" },
              { label: "Manual evidence only", count: 9, variant: "neutral" },
            ]}
          />
          <SegmentedBar
            total={5000}
            tone="solid"
            isLead
            segments={[
              { label: "Failed", count: 1, variant: "error" },
              { label: "Insufficient evidence", count: 2, variant: "info" },
              { label: "Passed", count: 4996, variant: "success" },
            ]}
          />
          <SegmentedBar
            total={48}
            tone="muted"
            segments={[
              { label: "Failed", count: 5, variant: "error" },
              { label: "Insufficient evidence", count: 2, variant: "info" },
              { label: "Passed", count: 41, variant: "success" },
            ]}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-severity" title="Severity grid">
        <WideSpecimen id="severity-matrix" label="Risk matrix: likelihood by impact, only cells that hold risks coloured">
          <SeverityMatrixSpecimen />
        </WideSpecimen>
      </Group>

      <Group id="gallery-facts" title="Facts">
        <WideSpecimen id="facts-page" label="Page strip">
          <Facts
            aria-label="Control facts"
            items={[
              { label: "Owner", value: <Person person={priya} /> },
              { label: "Result", value: <CheckResultBadge result="failed" /> },
              { label: "Due", value: <DueText date="2026-11-28" state="overdue" /> },
              { label: "State", value: <LifecycleText kind="record" state="active" /> },
            ]}
          />
        </WideSpecimen>
        <Specimen id="facts-peek" label="Peek: label beside value">
          <Facts
            placement="peek"
            aria-label="Vendor facts"
            items={[
              { label: "Owner", value: <Person person={daniel} /> },
              { label: "Reviewed", value: <DateText value="2026-11-20" /> },
              { label: "Closure timeliness", value: <Text>Within 30 days</Text> },
            ]}
          />
        </Specimen>
        <Specimen id="facts-stack" label="Stack: label over value">
          <Facts
            placement="stack"
            aria-label="Token facts"
            items={[
              { label: "Created", value: <DateText value="2026-12-01T10:30:00Z" withTime /> },
              { label: "Empty values close up", value: null },
              { label: "Scope", value: <Text>Upload evidence</Text> },
            ]}
          />
        </Specimen>
      </Group>

      <Group id="gallery-aside-section" title="Repeated parts of a page">
        <WideSpecimen id="aside-section" label="What it is and its facts on the left, its records on the right">
          <AsideSections>
            {["Context and scope", "Leadership"].map((title) => (
              <AsideSection
                key={title}
                title={title}
                state={<LifecycleText kind="record" state="active" />}
                facts={<Facts placement="peek" aria-label={`${title} facts`} items={[{ label: "Active entries", value: "5" }]} />}
              >
                <Rows kind="links" aria-label={`${title} records`}>
                  <ListRow title="Program scope" href="#aside-section" status={<RowGoEnd count={5} />} />
                  <ListRow title="Interested parties" href="#aside-section" status={<RowGoEnd count="None yet" />} />
                </Rows>
              </AsideSection>
            ))}
          </AsideSections>
        </WideSpecimen>
      </Group>

      <Group id="gallery-settings" title="Settings">
        <WideSpecimen id="settings-group" label="Group of setting rows">
          <SettingsGroup title="Notifications" description="What the workspace sends to its members.">
            <SettingRows aria-label="Notification settings">
              <SettingRow label="Weekly digest" description="Sent on Monday morning." value={<Text>On</Text>} />
              <SettingRow label="Failing checks" value={<Button label="Change" variant="secondary" />} />
            </SettingRows>
          </SettingsGroup>
        </WideSpecimen>
      </Group>
    </>
  );
}

/** Values joined on one quiet line. */
export function InlineFactsGroup() {
  return (
    <Group id="gallery-inline-facts" title="Inline facts">
      <Specimen id="inline-facts-dot" label="Meta line, at most three facts">
        <InlineFacts items={[personFact(priya), <DateText key="d" value="2026-12-03" />, "CC8.1"]} />
      </Specimen>
      <Specimen id="inline-facts-body" label="Body size, spaced">
        <InlineFacts tone="body" separator="space" items={["5 failed", "2 insufficient evidence"]} />
      </Specimen>
      <Specimen id="fact-pills" label="A record's facts where they have no room beside the content">
        <FactPills
          labels={["Owner", "Review due"]}
          status={<LifecycleText kind="record" state="active" />}
          facts={[
            <MetadataListItem key="owner" label="Owner"><Person person={priya} inline /></MetadataListItem>,
            <MetadataListItem key="review" label="Review due"><DateText value="2026-12-03" /></MetadataListItem>,
            <MetadataListItem key="tier" label="Tier">High</MetadataListItem>,
            <MetadataListItem key="certificate" label="Certificate">SOC 2 Type 2</MetadataListItem>,
          ]}
        />
      </Specimen>
    </Group>
  );
}

/** Counts, rows, the register table and history entries. */
export function ListGroups() {
  const [current, setCurrent] = useState<string | null>("ctl-2");
  return (
    <>
      <Group id="gallery-count-links" title="Count links">
        <Specimen id="count-links" label="Counts above a list">
          <CountLinks
            aria-label="Controls by result"
            items={[
              { id: "failed", label: "Failed", count: 3, href: "#gallery-count-links" },
              { id: "insufficient", label: "Insufficient evidence", count: 2, href: "#gallery-count-links", isCurrent: true },
              { id: "not-run", label: "Not run", count: 0, href: "#gallery-count-links" },
            ]}
          />
        </Specimen>
      </Group>

      <Group id="gallery-rows" title="List rows">
        <WideSpecimen id="rows-records" label="Whole row is the link, status at the end">
          <Rows aria-label="Controls">
            {controls.map((row) => (
              <ListRow
                key={row.id}
                title={row.title}
                status={<CheckResultBadge result={row.result} />}
                meta={<InlineFacts items={[row.code, row.owner ? personFact(row.owner) : "No owner"]} />}
                date={<DateText value={row.due} />}
                onActivate={() => setCurrent(row.id)}
                isCurrent={current === row.id}
                menu={<MoreMenu label={`Actions for ${row.code}`} alignment="end" items={[
                  { label: "Assign owner", onClick: () => undefined },
                  { label: "Retire control", onClick: () => undefined },
                ]} />}
              />
            ))}
          </Rows>
        </WideSpecimen>
        <WideSpecimen id="rows-folded" label="Folded rows">
          <FoldedRows label="2 retired controls">
            <Rows aria-label="Retired controls">
              <ListRow title="Paper access logs are kept for a year" meta="CC6.4" />
              <ListRow title="Visitors sign in at reception" meta="CC6.5" />
            </Rows>
          </FoldedRows>
        </WideSpecimen>
      </Group>

      <Group id="gallery-register-table" title="Register table">
        <WideSpecimen id="register-table" label="Records">
          <RegisterTable
            kind="records"
            aria-label="Controls"
            data={controls}
            idKey="id"
            columns={controlColumns}
            narrowColumns={controlNarrowColumns}
          />
        </WideSpecimen>
        <WideSpecimen id="register-table-list" label="One-column list in groups (RowSummary rows in RowSections)">
          <RowSections>
            <RowSection label={<CheckResultBadge result="failed" />} count={2}>
              <RegisterTable
                kind="records"
                aria-label="Failed controls"
                data={controls.slice(0, 2)}
                idKey="id"
                isOneColumnList
                columns={[{
                  key: "title",
                  header: "Control",
                  width: proportional(1, { minWidth: 0 }),
                  renderCell: (row: ControlRow) => (
                    <RowSummary
                      title={<a href="#gallery-register-table">{row.title}</a>}
                      status={<CheckResultBadge result={row.result} />}
                      meta={<InlineFacts items={[row.code, row.owner ? personFact(row.owner) : "No owner", <DateText key="due" value={row.due} />]} />}
                    />
                  ),
                }]}
              />
            </RowSection>
            <RowSection label={<CheckResultBadge result="passed" />} count={14} defaultIsOpen={false}>
              <Text color="secondary">Folded rows.</Text>
            </RowSection>
          </RowSections>
        </WideSpecimen>
        <WideSpecimen id="register-table-empty" label="No rows: one line where the first row would be">
          <RegisterTable
            kind="records"
            aria-label="Controls with no owner"
            data={[] as ControlRow[]}
            idKey="id"
            columns={controlColumns}
            narrowColumns={controlNarrowColumns}
            emptyState={<Text color="secondary">Every control has an owner.</Text>}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-timeline" title="Timeline">
        <WideSpecimen id="timeline-entry" label="A history: entries on one rail, newest first">
          <Timeline aria-label="Revisions">
            <TimelineEntry
              icon="oc:statusOn"
              tone="success"
              title="Revision 3"
              status={<LifecycleText kind="record" state="active" />}
              at={<DateText value="2026-12-03T09:00:00Z" withTime />}
              by={[personFact(priya)]}
              changes={[
                { key: "owner", label: "Owner", before: <Person person={daniel} />, after: <Person person={priya} /> },
                { key: "due", label: "Due", before: <DateText value="2026-12-01" />, after: <DateText value="2026-12-22" /> },
              ]}
              full={<Text>Every field of revision 3.</Text>}
            >
              <Text>Owner changed after the team reorganisation.</Text>
            </TimelineEntry>
            <TimelineEntry icon="oc:draft" title="Revision 2" at={<DateText value="2026-11-20" />} by={[personFact(daniel)]} changes={[]} noChanges="Nothing shown here changed." />
            <TimelineEntry icon="oc:add" title="Revision 1" at={<DateText value="2026-11-02" />} by={["Created", personFact(daniel)]} />
          </Timeline>
        </WideSpecimen>
      </Group>
    </>
  );
}

const LIKELIHOOD_WORDS = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"];
const SPECIMEN_COUNTS: Record<string, number> = { "5-4": 1, "4-4": 2, "4-2": 1, "3-3": 3, "2-5": 1, "1-1": 2, "2-2": 1 };

function bandOf(score: number): Severity {
  return score <= 2 ? "low" : score === 3 ? "medium" : "high";
}

/** The risk register's matrix as `RiskMatrix` builds it: a cell with risks is a toggle that filters the list. */
function SeverityMatrixSpecimen() {
  const [selected, setSelected] = useState<string | null>(null);
  const scores = [1, 2, 3, 4, 5];
  return (
    <>
      <SeverityGrid
        label="Inherent risk matrix, likelihood by impact"
        corner="Likelihood"
        columnAxis="Impact"
        columns={scores.map((impact) => ({ key: String(impact), header: <Text hasTabularNumbers>{impact}</Text> }))}
        rows={[...scores].reverse().map((likelihood) => ({
          key: String(likelihood),
          header: <InlineFacts separator="space" items={[<Text key="n" hasTabularNumbers>{likelihood}</Text>, <Text key="w" color="secondary">{LIKELIHOOD_WORDS[likelihood - 1]}</Text>]} />,
          cells: scores.map((impact) => {
            const cell = `${likelihood}-${impact}`;
            const count = SPECIMEN_COUNTS[cell] ?? 0;
            const band = [bandOf(likelihood), bandOf(impact)].includes("high") ? "high" : [bandOf(likelihood), bandOf(impact)].includes("medium") ? "medium" : "low";
            return {
              key: String(impact),
              severity: count > 0 ? band : undefined,
              content: count > 0 && (
                <ToggleButton label={`${count} risks`} isPressed={selected === cell} onPressedChange={(pressed) => setSelected(pressed ? cell : null)}>
                  <Text as="span" hasTabularNumbers weight="medium">{count}</Text>
                </ToggleButton>
              ),
            };
          }),
        }))}
      />
      <SeverityLegend label="Risk matrix colours" steps={[{ severity: "low", label: "Low risk" }, { severity: "medium", label: "Medium risk" }, { severity: "high", label: "High risk" }]} />
    </>
  );
}
