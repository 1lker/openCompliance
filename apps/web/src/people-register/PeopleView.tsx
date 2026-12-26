import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import AudienceDirectoryDrawer from "../policy-acknowledgements/AudienceDirectoryDrawer";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { downloadFailureText } from "../shared/downloadFailure";
import RegisterImportDrawer from "../register-import/RegisterImportDrawer";
import { useIsNarrow } from "../ui/breakpoints";
import { Page, ViewTabs } from "../ui/layout";
import { formatDate } from "../ui/format";
import { ActionLink } from "../ui/layout/ActionLink";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Notice } from "../ui/states/Notice";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import AccountList from "./AccountList";
import PastAccountList from "./PastAccountList";
import AddNewHireDialog from "./AddNewHireDialog";
import DeviceList from "./DeviceList";
import LeaverList from "./LeaverList";
import NewHireList from "./NewHireList";
import NewHireStepsDrawer from "./NewHireStepsDrawer";
import { exportNewHires } from "./newHiresTransport";
import { exportOffboarding } from "./offboardingTransport";
import OffboardingSetupDrawer from "./OffboardingSetupDrawer";
import OrgChart from "./OrgChart";
import PeopleList from "./PeopleList";
import SourceTab, { failureText } from "./SourceTab";
import { leaversPageQuery, newHiresPageQuery, peopleKeys, peopleSourceQuery, rememberTraining } from "./queries";
import { isPeopleTab, parsePeopleRoute, peopleHref, peopleSearch, type PeopleRoute, type PeopleTab } from "./route";
import TrainingCatalogue from "./TrainingCatalogue";
import TrainingDrawer from "./TrainingDrawer";
import type { TrainingDetail } from "./transport";
import TrainingList from "./TrainingList";
import { saveBlob } from "../shared/download";

const TABS: readonly { id: PeopleTab; label: string }[] = [
  { id: "people", get label() { return translate("peopleView.people"); } },
  { id: "devices", get label() { return translate("peopleView.devices"); } },
  { id: "org-chart", get label() { return translate("peopleView.organisationChart"); } },
  { id: "trainings", get label() { return translate("peopleView.trainings"); } },
  { id: "new-hires", get label() { return translate("newHires.title"); } },
  { id: "leavers", get label() { return translate("peopleView.leavers"); } },
  { id: "source", get label() { return translate("peopleView.source"); } },
  // Last, so that no tab before it moves into the menu of a narrow row.
  { id: "accounts", get label() { return translate("peopleView.accounts"); } },
];

/**
 * DESIGN.md pattern 5 (people tables) inside pattern 1 (register), under its own People rail item: everyone the program
 * covers, from the identity
 * provider, the HR roster and manual entries, with their policies, trainings and screening; and the trainings
 * assigned to them, each with who has completed it; everyone who started, with their onboarding checklist; and everyone
 * who left, with the proof that their access was removed
 * from each system on time; and every account the connected systems list, by person; and every managed device by person, with the security settings its device manager
 * reports. The directory's groups and exclusions open in a side drawer, and so do the systems and the
 * deadline leavers are checked against.
 */
export default function PeopleView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(["people", "register-import"]);
  const route = parsePeopleRoute(search);
  const isNarrow = useIsNarrow();
  const queryClient = useQueryClient();
  const [directoryOpen, setDirectoryOpen] = useState(false);
  const [addingPerson, setAddingPerson] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [creating, setCreating] = useState<"blank" | "catalogue" | null>(null);
  const [setupOpen, setSetupOpen] = useState(false);
  const [stepsOpen, setStepsOpen] = useState(false);
  const [addingNewHire, setAddingNewHire] = useState(false);
  const [exporting, setExporting] = useState(false);
  const toast = useActionToast();
  const leavers = useQuery({
    ...leaversPageQuery(access, { period: route.period, state: route.leaverState, page: route.page }),
    enabled: route.tab === "leavers",
  });
  const newHires = useQuery({
    ...newHiresPageQuery(access, { period: route.period, state: route.newHireState, page: route.page }),
    enabled: route.tab === "new-hires",
  });
  // The list says when someone in the source may have left; without an answer it simply says nothing.
  const source = useQuery({ ...peopleSourceQuery(access), enabled: route.tab === "people" });
  const unread = source.data?.source?.failure ? source.data.source : null;
  const toConfirm = source.data?.source?.current ? source.data.source.toConfirm : 0;
  const hrActiveLeavers = source.data?.hrActiveLeavers ?? 0;
  const hrListOutdatedAsOf = source.data?.hrListOutdatedAsOf;
  const navigate = (next: Partial<PeopleRoute>, options: NavigateSearchOptions = { replace: true, settled: true }) =>
    onNavigateSearch(peopleSearch({ ...route, ...next }), options);
  const onScopeError = (failure: unknown) => onAccessChange(failure instanceof ApiError ? failure : undefined);

  const exportList = () => {
    if (exporting) return;
    const [read, done, failed] = route.tab === "new-hires"
      ? [exportNewHires, t("newHires.exported"), t("newHires.couldNotExport")] as const
      : [exportOffboarding, t("peopleView.leaversExportedAsCSV"), t("peopleView.couldNotExportLeavers")] as const;
    setExporting(true);
    const controller = new AbortController();
    void read(access, route.period, withRequestTimeout(controller.signal, LARGE_DOWNLOAD_TIMEOUT_MS)).then(
      ({ blob, filename }) => { saveBlob(blob, filename); toast.done(done); },
      (failure: unknown) => {
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onScopeError(failure);
        else toast.failed(apiErrorCode(failure) === "export_too_large" ? t("export.tooLarge", { ns: "register-import" })
          : downloadFailureText(failure, failed));
      },
    ).finally(() => setExporting(false));
  };

  const primaryAction = route.tab === "trainings"
    ? <Button data-create-action="true" label={t("peopleView.newTraining")} variant="primary" onClick={() => setCreating("blank")} />
    : route.tab === "new-hires"
      ? <Button data-create-action="true" label={t("newHires.add")} variant="primary" onClick={() => setAddingNewHire(true)} />
    : route.tab === "leavers"
      ? <Button label={leavers.data?.systems.some((system) => system.kind === "checklist") ? t("peopleView.offboardingSettings") : t("peopleView.systemsDeadline")}
        variant="secondary" isDisabled={!leavers.data} onClick={() => setSetupOpen(true)} />
      : <Button data-create-action="true" label={t("peopleView.addPerson")} variant="primary" onClick={() => setAddingPerson(true)} />;
  const secondaryActions = route.tab === "people" || route.tab === "accounts" || route.tab === "devices" || route.tab === "org-chart"
    ? (
      <>
        <Button label={t("peopleView.groupsExclusions")} variant="secondary" onClick={() => setDirectoryOpen(true)} />
        {/* On a phone the menu would take in the button beside it, so the import is offered from a tablet up. */}
        {route.tab === "people" && !isNarrow && (
          <PageHeaderMenu label={t("register-import:more.people")}
            items={[{ label: t("register-import:open"), onClick: () => setImportOpen(true) }]} />
        )}
      </>
    )
    : route.tab === "new-hires"
    ? (
      <>
        <Button label={t("newHires.steps")} variant="secondary" isDisabled={!newHires.data} onClick={() => setStepsOpen(true)} />
        <Button label={t("peopleView.exportCSV")} variant="secondary" isLoading={exporting} onClick={exportList} />
      </>
    )
    : route.tab === "leavers"
    ? <Button label={t("peopleView.exportCSV")} variant="secondary" isLoading={exporting} onClick={exportList} />
    : route.tab === "trainings"
      ? <Button label={t("catalogue.title")} variant="secondary" onClick={() => setCreating("catalogue")} />
      : undefined;

  return (
    <Page
      type="register"
      title={t("peopleView.people")}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      toolbar={(
        <ViewTabs
          label={t("peopleView.peopleViews")}
          tabs={TABS.map((tab) => ({ ...tab, href: peopleHref({ tab: tab.id }) }))}
          currentId={route.tab}
          onSelect={(id) => onNavigateSearch(peopleSearch({ tab: isPeopleTab(id) ? id : "people" }),
            { replace: false, settled: true })}
        />
      )}
      overlays={(
        <>
          <AudienceDirectoryDrawer
            access={access}
            isOpen={addingPerson}
            addPersonOnly
            onClose={() => setAddingPerson(false)}
            onChanged={() => void queryClient.invalidateQueries({ queryKey: peopleKeys.all(access) })}
            onScopeError={onScopeError}
          />
          <AudienceDirectoryDrawer
            access={access}
            isOpen={directoryOpen}
            onClose={() => setDirectoryOpen(false)}
            onChanged={() => void queryClient.invalidateQueries({ queryKey: peopleKeys.all(access) })}
            onScopeError={onScopeError}
          />
          <RegisterImportDrawer
            access={access}
            register="people"
            isOpen={importOpen}
            onClose={() => setImportOpen(false)}
            onChanged={() => void queryClient.invalidateQueries({ queryKey: peopleKeys.all(access) })}
            onAccessChange={onScopeError}
          />
          <OffboardingSetupDrawer
            access={access}
            isOpen={setupOpen}
            settings={leavers.data?.settings}
            systems={leavers.data?.systems ?? []}
            connectors={leavers.data?.connectors ?? []}
            onClose={() => setSetupOpen(false)}
            onScopeError={onScopeError}
          />
          <NewHireStepsDrawer access={access} isOpen={stepsOpen} steps={newHires.data} onClose={() => setStepsOpen(false)}
            onScopeError={onScopeError} />
          {addingNewHire && (
            <AddNewHireDialog
              access={access}
              onClose={() => setAddingNewHire(false)}
              onAdded={(record) => {
                setAddingNewHire(false);
                navigate({ peek: record.id }, { settled: true });
              }}
              onScopeError={onScopeError}
            />
          )}
          <OverlayPresence value={creating}>
            {(source) => {
              const props = {
                access,
                onClose: () => setCreating(null),
                onScopeError,
                onSaved: (detail: TrainingDetail) => {
                  rememberTraining(queryClient, access, detail);
                  setCreating(null);
                  navigate({ tab: "trainings", peek: detail.training.id }, { settled: true });
                },
              };
              return source === "catalogue"
                ? <TrainingCatalogue {...props} />
                : <TrainingDrawer {...props} training={null} />;
            }}
          </OverlayPresence>
        </>
      )}
    >
      {route.tab === "source" ? (
        <SourceTab access={access} route={route} onNavigate={navigate} onScopeError={onScopeError} />
      ) : route.tab === "new-hires" ? (
        <NewHireList access={access} route={route} onNavigate={navigate} onAdd={() => setAddingNewHire(true)}
          onScopeError={onScopeError} />
      ) : route.tab === "leavers" ? (
        <LeaverList access={access} route={route} onNavigate={navigate} onOpenSetup={() => setSetupOpen(true)}
          onScopeError={onScopeError} />
      ) : route.tab === "trainings" ? (
        <TrainingList access={access} route={route} onNavigate={navigate} onCreate={() => setCreating("blank")}
          onScopeError={onScopeError} />
      ) : route.tab === "accounts" ? (
        route.month
          ? <PastAccountList access={access} route={route} month={route.month} onNavigate={navigate} />
          : <AccountList access={access} route={route} onNavigate={navigate} />
      ) : route.tab === "devices" ? (
        <DeviceList access={access} route={route} onNavigate={navigate} />
      ) : route.tab === "org-chart" ? (
        <OrgChart access={access} route={route} onNavigate={navigate} onScopeError={onScopeError} />
      ) : (
        <>
          {unread && (
            <Notice status="warning" title={failureText(unread)} description={t("source.failureConsequence")}
              action={<ActionLink href={peopleHref({ tab: "source" })} label={t("source.openSource")} />} />
          )}
          {toConfirm > 0 && (
            <Notice status="info" title={t("source.mayHaveLeft", { count: toConfirm, value: inlineCount(toConfirm) })}
              action={<ActionLink href={peopleHref({ tab: "source", accounts: "to_confirm" })} label={t("source.reviewAccounts")} />} />
          )}
          {hrActiveLeavers > 0 && !route.hrActive && (
            <Notice status="info" title={t("hrActive.notice", { count: hrActiveLeavers, value: inlineCount(hrActiveLeavers) })}
              action={<ActionLink href={peopleHref({ status: "left", hrActive: true })} label={t("hrActive.show")} />} />
          )}
          {hrListOutdatedAsOf && route.status !== "active" && (
            <Text type="supporting">{t("hrActive.outdated", { date: formatDate(hrListOutdatedAsOf) })}</Text>
          )}
          <PeopleList access={access} hrActiveLeavers={hrActiveLeavers} onScopeError={onScopeError} route={route} onNavigate={navigate} onOpenDirectory={() => setDirectoryOpen(true)} />
        </>
      )}
    </Page>
  );
}
