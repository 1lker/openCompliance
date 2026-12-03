import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer } from "@astryxdesign/core/Drawer";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, Table, type TableColumn, useTableSortable, useTableSortableState } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlDetailSection, { type ControlDetailTab, useStaleControlPins } from "./ControlDetailSection";
import { applicabilityLabel, ControlOwner } from "./ControlFields";
import { EvidenceState, ReviewDate } from "./ControlStates";
import "./controls-register.css";
import { controlsRegisterHref } from "./FocusedControl";
import type { Control } from "./transport";
import { compactRegisterQuery, useMediaQuery, wideRegisterQuery } from "./useMediaQuery";
import { useControlRegister } from "./useControlRegister";

type ApplicabilityFilter = "all" | Control["applicability"];
type Opened = { kind: "loading" | "unavailable" | "error"; id: string };

const applicabilityOptions = [
  { value: "all", label: "All controls" },
  { value: "applicable", label: "Applicable" },
  { value: "excluded", label: "Excluded" },
];

function matches(control: Control, query: string, applicability: ApplicabilityFilter) {
  if (applicability !== "all" && control.applicability !== applicability) return false;
  if (!query) return true;
  const needle = query.toLocaleLowerCase();
  return [control.title, control.objective, control.scope, control.ownerMemberId]
    .some((value) => value.toLocaleLowerCase().includes(needle));
}

export default function ControlRegister({
  access,
  initialSelectedId,
  initialTab,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  initialSelectedId?: string;
  initialTab?: ControlDetailTab;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, paging, receiptRefresh, refreshReplayed, loadOlder, save, revise, loadLatest, openById, handleHistoryError, retry } =
    useControlRegister(access, onAccessChange);
  const [form, setForm] = useState<"new" | Control>();
  const [selectedId, setSelectedId] = useState<string | undefined>(initialSelectedId);
  const [opened, setOpened] = useState<Opened>();
  const [openAttempt, setOpenAttempt] = useState(0);
  const stalePins = useStaleControlPins();
  const [tab, setTabState] = useState<ControlDetailTab>(initialTab ?? "evidence");
  const [announcement, setAnnouncement] = useState("");
  const [query, setQuery] = useState("");
  const [applicability, setApplicability] = useState<ApplicabilityFilter>("all");
  const wide = useMediaQuery(wideRegisterQuery);
  const compact = useMediaQuery(compactRegisterQuery);
  const newControl = useRef<HTMLButtonElement>(null);
  const editControl = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const rowLinks = useRef(new Map<string, HTMLAnchorElement | HTMLButtonElement>());
  const pendingFocus = useRef<"new" | "edit" | "detail" | { row: string } | undefined>(undefined);
  const afterDrawerClose = useRef<(() => void) | undefined>(undefined);
  const editing = form === "new" ? undefined : form;
  const controls = state.kind === "ready" ? state.controls : [];
  const selected = controls.find(({ id }) => id === selectedId);
  const visible = useMemo(() => controls.filter((control) => matches(control, query.trim(), applicability)), [controls, query, applicability]);
  const { sortedData, sortConfig } = useTableSortableState<Control>({ data: visible });
  const sortPlugin = useTableSortable<Control>(sortConfig);
  const hasSelected = Boolean(selected);
  const openByIdRef = useRef(openById);
  openByIdRef.current = openById;

  function setTab(next: ControlDetailTab) {
    setTabState(next);
    writeUrl(selectedId, next);
  }

  function writeUrl(id?: string, detailTab: ControlDetailTab = "evidence") {
    const href = controlsRegisterHref(id, detailTab);
    if (window.location.pathname + window.location.search !== href) window.history.replaceState(window.history.state, "", href);
  }

  function openDetail(control: Control) {
    const nextTab = control.id === selectedId ? tab : "evidence";
    if (control.id !== selectedId) {
      if (editing) setForm(undefined);
      setTabState("evidence");
    }
    setOpened(undefined);
    setSelectedId(control.id);
    writeUrl(control.id, nextTab);
    if (control.id === selectedId && detailHeading.current) {
      detailHeading.current.focus();
    } else {
      pendingFocus.current = "detail";
    }
  }

  function closeDetail() {
    const id = selectedId;
    setSelectedId(undefined);
    setOpened(undefined);
    writeUrl();
    if (id) pendingFocus.current = { row: id };
  }

  useEffect(() => {
    if (state.kind !== "ready" || !selectedId || hasSelected) return;
    const controller = new AbortController();
    const id = selectedId;
    setOpened({ kind: "loading", id });
    void openByIdRef.current(id, controller.signal).then((result) => {
      if (controller.signal.aborted || !result) return;
      if (typeof result === "string") setOpened({ kind: result, id });
      else {
        setOpened(undefined);
        pendingFocus.current = "detail";
      }
    });
    return () => controller.abort();
  }, [state.kind, selectedId, hasSelected, openAttempt]);

  useEffect(() => {
    // The native dialog returns focus to its opener before it fires "close"; move focus after that.
    const onClose = (event: Event) => {
      if (!(event.target instanceof HTMLDialogElement)) return;
      const next = afterDrawerClose.current;
      afterDrawerClose.current = undefined;
      next?.();
    };
    document.addEventListener("close", onClose, true);
    return () => document.removeEventListener("close", onClose, true);
  }, []);

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!selected) return;
    const latest = await loadLatest(selected, signal);
    if (latest && !signal.aborted) detailHeading.current?.focus();
  }

  function loadSavedControl(receipt: Control) {
    void refreshReplayed(receipt, (current) => {
      setAnnouncement(receipt.revision === 1 ? "Control saved." : "Control revision saved.");
      openDetail(current);
    });
  }

  useLayoutEffect(() => {
    const target = pendingFocus.current;
    const element = target === "detail" ? detailHeading.current
      : target === "edit" ? editControl.current
      : target === "new" ? newControl.current
      : typeof target === "object" ? rowLinks.current.get(target.row) ?? null
      : null;
    if (element) {
      pendingFocus.current = undefined;
      element.focus();
    }
  }, [form, receiptRefresh, selected, selectedId, opened]);

  if (state.kind === "loading") return <WorkspacePending view="controls" />;
  if (state.kind === "unavailable") {
    return <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />;
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (receiptRefresh) {
    const failed = receiptRefresh.kind === "error";
    return (
      <Banner
        status={failed ? "warning" : "info"}
        role={failed ? "alert" : "status"}
        title={`Revision ${receiptRefresh.receipt.revision} was saved`}
        description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
        endContent={failed ? (
          <Button label="Retry" onClick={() => loadSavedControl(receiptRefresh.receipt)} />
        ) : undefined}
      />
    );
  }
  if (state.kind !== "ready") return null;

  const detailOpen = Boolean(selectedId);
  const stacked = compact || (wide && detailOpen);
  const showList = wide || !detailOpen;
  const backAction = !wide && detailOpen ? (
    <VStack hAlign="start"><Button label="Back to controls" variant="ghost" icon={<Icon icon="chevronLeft" />} onClick={closeDetail} /></VStack>
  ) : undefined;

  const titleColumn: TableColumn<Control> = {
    key: "title",
    header: "Control",
    sortable: true,
    width: proportional(1, { minWidth: stacked ? 0 : 160 }),
    renderCell: (control) => (
      <VStack gap={0.5} hAlign="start" className="controls-row-title">
        <Link
          ref={(element) => {
            if (element) rowLinks.current.set(control.id, element);
            else rowLinks.current.delete(control.id);
          }}
          href={controlsRegisterHref(control.id)}
          aria-current={control.id === selectedId ? "true" : undefined}
          className="controls-row-link"
          onClick={(event) => {
            event.preventDefault();
            openDetail(control);
          }}
        >
          {control.title}
        </Link>
        {stacked && (
          <VStack gap={0.5} hAlign="start">
            <Text as="span" type="supporting" color="secondary">
              <ControlOwner control={control} /> · {applicabilityLabel(control)}
            </Text>
            <HStack as="span" gap={2} wrap="wrap" vAlign="center">
              <Text as="span" type="supporting" color="secondary"><EvidenceState control={control} /></Text>
              <Text as="span" type="supporting" color="secondary">Review <ReviewDate control={control} /></Text>
            </HStack>
          </VStack>
        )}
      </VStack>
    ),
  };
  const columns: TableColumn<Control>[] = stacked ? [titleColumn] : [
    titleColumn,
    { key: "owner", header: "Owner", width: proportional(1, { minWidth: 140 }), renderCell: (control) => <ControlOwner control={control} /> },
    { key: "evidence", header: "Evidence", width: proportional(1, { minWidth: 150 }), renderCell: (control) => <EvidenceState control={control} /> },
    { key: "applicability", header: "Applicability", width: pixel(124), renderCell: applicabilityLabel },
    {
      key: "nextReviewOn",
      header: "Next review",
      sortable: true,
      width: proportional(1, { minWidth: 190 }),
      renderCell: (control) => <ReviewDate control={control} />,
    },
  ];

  const list = (
    <VStack as="section" aria-label="Control definitions" gap={3} className="controls-list">
      {controls.length ? (
        <>
          <div role="search" aria-label="Filter controls" className="controls-filters">
            <TextInput label="Search controls" type="search" startIcon="search" value={query} onChange={setQuery} width="100%" />
            <Selector
              label="Applicability"
              options={applicabilityOptions}
              value={applicability}
              onChange={(value) => setApplicability(value === "applicable" || value === "excluded" ? value : "all")}
              width="100%"
            />
          </div>
          <Text as="p" type="supporting" color="secondary" role="status" hasTabularNumbers>
            {sortedData.length === controls.length
              ? `${controls.length} ${controls.length === 1 ? "control" : "controls"}${state.nextBefore ? " loaded" : ""}`
              : `${sortedData.length} of ${controls.length} controls`}
          </Text>
          {sortedData.length ? (
            <Table
              aria-label="Control definitions"
              data={sortedData}
              idKey="id"
              density="compact"
              columns={columns}
              plugins={{ sort: sortPlugin }}
            />
          ) : (
            <EmptyState
              title="No controls match"
              headingLevel={3}
              description="Change the search or the applicability filter to see more controls."
              actions={<Button label="Clear filters" variant="secondary" onClick={() => { setQuery(""); setApplicability("all"); }} />}
            />
          )}
          {paging === "error" && <Text as="p" role="alert">Could not load older controls.</Text>}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry" : "Load older controls"}
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </VStack>
          )}
        </>
      ) : (
        <EmptyState title="No controls yet" headingLevel={2} description="Create a control definition to record its owner, scope, and next review date. Use New control to add the first one." />
      )}
    </VStack>
  );

  const detail = selected ? (
    <ControlDetailSection
      access={access}
      control={selected}
      headingRef={detailHeading}
      headingLevel={wide ? 2 : 1}
      backAction={backAction}
      tab={tab}
      setTab={setTab}
      stalePins={stalePins}
      onAccessError={handleHistoryError}
      onReloadControl={reloadSelectedControl}
      editAction={(
        <Button
          ref={editControl}
          label="Edit control"
          variant="primary"
          isDisabled={Boolean(form)}
          onClick={() => { setAnnouncement(""); setForm(selected); }}
        />
      )}
    />
  ) : opened ? (
    <VStack gap={4} className="controls-detail">
      {backAction}
      {opened.kind === "loading" ? <Spinner label="Loading control detail" />
        : opened.kind === "unavailable" ? <Banner status="warning" role="alert" title="Control unavailable." />
        : (
          <Banner status="error" role="alert" title="Could not load the control."
            endContent={<Button label="Retry loading control" onClick={() => setOpenAttempt((value) => value + 1)} />} />
        )}
    </VStack>
  ) : undefined;

  return (
    <VStack gap={5} style={{ overflowWrap: "anywhere" }}>
      {showList && (
        <HStack as="header" gap={3} wrap="wrap" justify="between" vAlign="center" className="controls-header">
          <Text as="p" color="secondary">Control definitions, their owners and review dates, with the evidence recorded for each revision.</Text>
          <Button
            ref={newControl}
            label="New control"
            variant={detail && wide ? "secondary" : "primary"}
            onClick={() => { setAnnouncement(""); setForm("new"); }}
          />
        </HStack>
      )}
      {announcement && <Text as="p" role="status">{announcement}</Text>}
      <div className={detail && wide ? "controls-layout controls-layout-split" : detail ? "controls-layout controls-layout-solo" : "controls-layout"}>
        {showList && list}
        {detail}
      </div>
      <Drawer
        isOpen={Boolean(form)}
        onOpenChange={(isOpen) => {
          if (!isOpen) {
            pendingFocus.current = editing ? "edit" : "new";
            afterDrawerClose.current = () => (editing ? editControl : newControl).current?.focus();
            setForm(undefined);
          }
        }}
        label={editing ? "Edit control definition" : "New control definition"}
        purpose="form"
        width={560}
        padding={5}
      >
        {form && (
          <ControlDefinitionForm
            key={editing ? `${editing.id}:${editing.revision}` : "new"}
            access={access}
            initial={editing}
            onAccessChange={onAccessChange}
            save={editing ? (definition, requestId, signal) => revise(editing, definition, requestId, signal) : save}
            onLoadLatest={editing ? async (signal) => {
              const latest = await loadLatest(editing, signal);
              if (!signal.aborted && latest) setForm(latest);
            } : undefined}
            onSaved={({ status, control }) => {
              afterDrawerClose.current = () => detailHeading.current?.focus();
              setForm(undefined);
              if (status === 200) {
                if (tab === "history") setTabState("evidence");
                loadSavedControl(control);
              } else {
                setAnnouncement(editing ? "Control revision saved." : "Control saved.");
                openDetail(control);
              }
            }}
            onCancel={() => {
              pendingFocus.current = editing ? "edit" : "new";
              afterDrawerClose.current = () => (editing ? editControl : newControl).current?.focus();
              setForm(undefined);
            }}
          />
        )}
      </Drawer>
    </VStack>
  );
}
