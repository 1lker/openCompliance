import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import GapView from "./GapView";
import ImportPackDrawer from "./ImportPackDrawer";
import { listPacks, newRequestId, packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
import { useFrameworkResource } from "./useFrameworkPacks";
import "./framework-packs.css";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
};

export function packHref(pack: PackSummary | ReturnType<typeof parsePackKey>, requirement?: string) {
  const params = new URLSearchParams({ view: "frameworks" });
  if (pack) params.set("pack", packKey(pack));
  if (requirement) params.set("requirement", requirement);
  return `/?${params}`;
}

export function OriginLabel({ pack }: { pack: Pick<PackSummary, "origin"> }) {
  return pack.origin === "custom" ? <Badge variant="neutral" label="Custom" /> : <Text type="supporting">Official identifiers</Text>;
}

export default function FrameworkPacks({ access, search, onNavigateSearch, onAccessChange }: Props) {
  const params = new URLSearchParams(search);
  const selected = parsePackKey(params.get("pack"));
  if (selected) {
    return (
      <GapView access={access} pack={selected} requirement={params.get("requirement")}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  return <PackCatalogue access={access} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}

function PackCatalogue({ access, onNavigateSearch, onAccessChange }: Omit<Props, "search">) {
  const read = useCallback((signal: AbortSignal) => listPacks(access, signal), [access]);
  const packs = useFrameworkResource(read, onAccessChange);
  const [importOpen, setImportOpen] = useState(false);
  const [busyKey, setBusyKey] = useState<string>();
  const [actionError, setActionError] = useState("");
  const importButton = useRef<HTMLButtonElement>(null);
  const requests = useRef(new Map<string, string>());

  async function toggle(pack: PackSummary) {
    const signal = packs.signal();
    if (!signal || busyKey) return;
    const key = `${packKey(pack)}:${!pack.active}`;
    const requestId = requests.current.get(key) ?? newRequestId();
    requests.current.set(key, requestId);
    setBusyKey(packKey(pack));
    setActionError("");
    try {
      const updated = await setActivation(access, pack, !pack.active, requestId, signal);
      requests.current.delete(key);
      if (updated.active) onNavigateSearch(packHref(updated).slice(1));
      else await packs.load();
    } catch (failure) {
      if (!packs.rejectScope(failure)) setActionError(`Could not ${pack.active ? "deactivate" : "activate"} ${pack.name}. Try again.`);
    } finally {
      setBusyKey(undefined);
    }
  }

  if (packs.status === "unavailable") {
    return <EmptyState title="Frameworks unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!packs.data) {
    return packs.status === "error" ? (
      <Banner status="error" role="alert" title="Could not load frameworks."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.load()} />} />
    ) : <WorkspacePending view="frameworks" />;
  }
  const rows = packs.data.value.map((pack) => ({ ...pack, key: packKey(pack) }));

  return (
    <VStack gap={4} className="framework-packs">
      <HStack gap={3} wrap="wrap" hAlign="between" vAlign="center" className="framework-packs-header">
        <Text type="supporting">Activate a framework to see which requirements have no control.</Text>
        <Button ref={importButton} label="Import custom pack" onClick={() => setImportOpen(true)} />
      </HStack>
      {packs.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh frameworks."
          description={`Showing results loaded ${packs.data.loadedAt.toISOString().slice(0, 16).replace("T", " ")} UTC.`}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.load()} />} />
      )}
      {actionError && <Banner status="error" role="alert" title={actionError} />}
      <Table
        data={rows}
        idKey="key"
        columns={[
          {
            key: "name", header: "Framework",
            renderCell: (pack) => (
              <VStack gap={1}>
                {pack.active ? <Link href={packHref(pack)} hasUnderline>{pack.name}</Link> : <Text weight="semibold">{pack.name}</Text>}
                <OriginLabel pack={pack} />
              </VStack>
            ),
          },
          { key: "edition", header: "Edition", renderCell: (pack) => <Text className="framework-mono">{pack.edition}</Text> },
          { key: "requirementCount", header: "Requirements", renderCell: (pack) => <Text className="framework-count">{pack.requirementCount}</Text> },
          { key: "active", header: "State", renderCell: (pack) => <Text>{pack.active ? "Active" : "Not active"}</Text> },
          {
            key: "action", header: "Action",
            renderCell: (pack) => (
              <Button label={pack.active ? `Deactivate ${pack.name}` : `Activate ${pack.name}`}
                variant={pack.active ? "ghost" : "secondary"} size="sm" isLoading={busyKey === packKey(pack)}
                isDisabled={busyKey !== undefined} onClick={() => void toggle(pack)} />
            ),
          },
        ]}
      />
      <ImportPackDrawer access={access} isOpen={importOpen}
        onClose={() => { setImportOpen(false); importButton.current?.focus(); }}
        onImported={(pack) => { setImportOpen(false); onNavigateSearch(packHref(pack).slice(1)); }}
        onScopeFailure={packs.rejectScope} />
    </VStack>
  );
}
