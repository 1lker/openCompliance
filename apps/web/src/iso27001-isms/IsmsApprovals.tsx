import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRegisterLocale } from "../i18n/RegisterLocale";
import type { ApiError } from "../shared/apiError";
import { isOneOf } from "../shared/decoders";
import { ListRow, Page, Rows, TightStack } from "../ui/layout";
import { ParentViewLink } from "../ui/layout/ArrivalBackLink";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { iso27001SoaListQuery } from "./queries";
import { kinds, registers } from "./registerApi";
import Registers from "./Registers";
import { buildIso27001Search, iso27001Href, parseIso27001Route, type Iso27001NavigateOptions, type Iso27001Route } from "./route";
import SoaSection from "./SoaSection";

/** The registers' own view, with nothing left over from the register shown before it. */
const REGISTER_LIST: Partial<Iso27001Route> = { section: "clauses", register: null, page: 0, peek: null, q: null, state: null };

/**
 * What an approver without program management opens of ISO 27001: the Statement of Applicability
 * and the ISMS registers they sign, read-only, with the approval beside each.
 */
export default function IsmsApprovals({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const route = useMemo(() => {
    const parsed = parseIso27001Route(search);
    return parsed.section === "clauses" ? parsed : { ...parsed, section: "soa" as const };
  }, [search]);
  const [approveRequested, setApproveRequested] = useState(false);
  const versions = useQuery(iso27001SoaListQuery(access, route.section === "soa")).data ?? [];
  const draft = versions.find((version) => version.status === "draft") ?? null;

  const navigate = useCallback((next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => {
    const changed = next.section !== undefined && next.section !== route.section;
    onNavigateSearch(
      buildIso27001Search(changed ? next : { ...route, ...next }),
      typeof options === "boolean" ? { replace: options, settled: true } : { ...options, settled: true },
    );
  }, [onNavigateSearch, route]);

  const register = isOneOf(kinds, route.register) ? route.register : null;
  return withRegisterLocale(
    <Page
      type="register"
      title={t("iso27001ISMS")}
      mark={{ kind: "framework", id: "iso-iec-27001" }}
      primaryAction={route.section === "soa" && draft ? (
        <Button label={t("approveVersion")} variant="primary"
          onClick={(event) => {
            event.currentTarget.focus();
            setApproveRequested(true);
          }} />
      ) : undefined}
      tabs={(
        <TabList value={route.section} aria-label={t("iso27001ISMSSections")}
          onChange={(value) => navigate(value === "clauses" ? REGISTER_LIST : { section: "soa" }, true)}>
          <Tab value="soa" label={t("statementOfApplicability")} />
          <Tab value="clauses" label={t("ismsRegisters")} />
        </TabList>
      )}
    >
      {route.section === "soa" ? (
        <SoaSection
          access={access}
          route={route}
          soaSummary={{
            activeDraft: draft,
            latestApproved: versions.find((version) => version.status === "approved") ?? null,
            canSeedFromAdopted: false,
          }}
          canManageSoa={false}
          newDraftRequested={false}
          approveRequested={approveRequested}
          onClearExternalRequests={() => setApproveRequested(false)}
          onNavigate={navigate}
          onAccessChange={onAccessChange}
        />
      ) : register ? (
        <TightStack>
          <ParentViewLink
            label={t("ismsRegisters")}
            href={iso27001Href(REGISTER_LIST)}
            onNavigateBack={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              navigate(REGISTER_LIST);
            }}
          />
          <Registers access={access} kind={register} route={route} onNavigate={navigate} onAccessChange={onAccessChange} />
        </TightStack>
      ) : (
        <Rows kind="links" aria-label={t("ismsRegisters")}>
          {kinds.map((kind) => (
            <ListRow
              key={kind}
              title={registers[kind].label}
              href={iso27001Href({ ...REGISTER_LIST, register: kind })}
              onActivate={() => navigate({ ...REGISTER_LIST, register: kind })}
            />
          ))}
        </Rows>
      )}
    </Page>,
  );
}
