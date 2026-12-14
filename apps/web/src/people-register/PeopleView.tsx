import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import AudienceDirectoryDrawer from "../policy-acknowledgements/AudienceDirectoryDrawer";
import { ApiError } from "../shared/apiError";
import { Page, ViewTabs } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { useQueryClient } from "@tanstack/react-query";
import PeopleList from "./PeopleList";
import { peopleKeys, rememberTraining } from "./queries";
import { parsePeopleRoute, peopleHref, peopleSearch, type PeopleRoute, type PeopleTab } from "./route";
import TrainingDrawer from "./TrainingDrawer";
import TrainingList from "./TrainingList";

const TABS: readonly { id: PeopleTab; label: string }[] = [
  { id: "people", label: "People" },
  { id: "trainings", label: "Trainings" },
];

/**
 * DESIGN.md pattern 5 (people tables) inside pattern 1 (register), under the Policies rail item: everyone the program
 * covers, from the identity
 * provider, the HR roster and manual entries, with their policies, trainings and screening; and the trainings
 * assigned to them, each with who has completed it. The directory's groups and exclusions open in a side drawer.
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
  const route = parsePeopleRoute(search);
  const queryClient = useQueryClient();
  const [directoryOpen, setDirectoryOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const navigate = (next: Partial<PeopleRoute>, options: NavigateSearchOptions = { replace: true, settled: true }) =>
    onNavigateSearch(peopleSearch({ ...route, ...next }), options);
  const onScopeError = (failure: unknown) => onAccessChange(failure instanceof ApiError ? failure : undefined);

  const primaryAction = route.tab === "trainings"
    ? <Button label="New training" variant="primary" onClick={() => setCreating(true)} />
    : <Button label="Groups & exclusions" variant="secondary" onClick={() => setDirectoryOpen(true)} />;

  return (
    <Page
      type="register"
      title="People"
      primaryAction={primaryAction}
      toolbar={(
        <ViewTabs
          label="People views"
          tabs={TABS.map((tab) => ({ ...tab, href: peopleHref({ tab: tab.id }) }))}
          currentId={route.tab}
          onSelect={(id) => onNavigateSearch(peopleSearch({ tab: id === "trainings" ? "trainings" : "people" }),
            { replace: false, settled: true })}
        />
      )}
      overlays={(
        <>
          <AudienceDirectoryDrawer
            access={access}
            isOpen={directoryOpen}
            onClose={() => setDirectoryOpen(false)}
            onChanged={() => void queryClient.invalidateQueries({ queryKey: peopleKeys.all(access) })}
            onScopeError={onScopeError}
          />
          <OverlayPresence value={creating}>
            <TrainingDrawer
              access={access}
              training={null}
              onClose={() => setCreating(false)}
              onScopeError={onScopeError}
              onSaved={(detail) => {
                rememberTraining(queryClient, access, detail);
                setCreating(false);
                navigate({ tab: "trainings", peek: detail.training.id }, { settled: true });
              }}
            />
          </OverlayPresence>
        </>
      )}
    >
      {route.tab === "trainings" ? (
        <TrainingList access={access} route={route} onNavigate={navigate} onCreate={() => setCreating(true)}
          onScopeError={onScopeError} />
      ) : (
        <PeopleList access={access} route={route} onNavigate={navigate} onOpenDirectory={() => setDirectoryOpen(true)} />
      )}
    </Page>
  );
}
