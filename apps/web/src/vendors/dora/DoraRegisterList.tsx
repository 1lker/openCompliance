import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useMemo, useState, type MouseEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { ApiError, isAuthError, isServerBusyError } from "../../shared/apiError";
import { useActionToast } from "../../ui/feedback";
import { ContentStack, FoldedRows, InlineFacts, ListRow, Page, PageFailure, RegisterTable, Rows, RowSection, RowSections, RowSummary } from "../../ui/layout";
import { Mark } from "../../ui/marks/Mark";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { EmptyState } from "../../ui/states/EmptyState";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { vendorMark } from "../catalog";
import { formatInlineCount } from "../labels";
import { vendorHref, vendorPeekHref, type VendorRoute } from "../route";
import { DoraVendorPeek, missingCount } from "./DoraVendorPeek";
import { EntityDrawer } from "./EntityDrawer";
import { FunctionDrawer } from "./FunctionDrawer";
import { FunctionRows } from "./FunctionRows";
import { GroupRows } from "./GroupRows";
import { doraRegisterQuery } from "./queries";
import { RemoveRow } from "./RemoveRow";
import {
  downloadDoraRegister, functionsOf, groupOf, saveDoraFunctions, saveDoraGroup, type DoraFunction, type DoraGroupUnit, type DoraRegisterVendor,
} from "./transport";
import { UnitDrawer } from "./UnitDrawer";

const ADD_FUNCTION_ID = "dora-function";
const ADD_UNIT_ID = "dora-unit";

/** A vendor's name with its mark, as every list of vendors shows it. */
function VendorName({ vendor, children }: { vendor: DoraRegisterVendor; children: ReactNode }) {
  const mark = vendorMark(vendor.catalogVendorId);
  return <Mark kind={mark?.kind ?? "vendor"} id={mark?.id ?? null} lazy placeholder>{children}</Mark>;
}

/** The vendors with an ICT contract, those that lack most first. A row opens what its vendor lacks. */
function ProviderTable({ vendors, route }: { vendors: DoraRegisterVendor[]; route: VendorRoute }) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const contracts = ({ contracts: { length: count } }: DoraRegisterVendor) => t("contracts", { count, number: formatInlineCount(count) });
  const columns: TableColumn<DoraRegisterVendor>[] = [{
    key: "vendor",
    header: tVendor("vendor"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (vendor) => (
      <RowSummary
        title={(
          <VendorName vendor={vendor}>
            <Link href={vendorPeekHref(route, vendor.id)} aria-current={route.peekId === vendor.id ? "true" : undefined}>{vendor.name}</Link>
          </VendorName>
        )}
        meta={<InlineFacts items={[contracts(vendor)]} />}
        columns={[{ key: "contracts", size: "text", namesItself: true, content: contracts(vendor) }]}
        statusSize="long"
        status={missingCount(vendor) > 0
          ? <MissingFactsText count={missingCount(vendor)} />
          : <Text type="supporting" color="secondary">{t("nothingMissing")}</Text>}
      />
    ),
  }];
  return <RegisterTable aria-label={tVendor("vendors")} data={vendors} idKey="id" columns={columns} isOneColumnList />;
}

/**
 * The register of information DORA asks for: the entity that keeps it, the vendors with a contract for ICT services
 * and what each still lacks. It states what is missing, never whether the register would be accepted.
 */
export function DoraRegisterList({ access, route, tabs, primaryAction, secondaryActions, overlays, onStep, onClosePeek, onNavigate, onAccessChange }: {
  access: WorkspaceAccess;
  route: VendorRoute;
  tabs: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  overlays?: ReactNode;
  onStep: (vendorId: string) => void;
  onClosePeek: () => void;
  onNavigate?: (event: MouseEvent) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const toast = useActionToast();
  const query = useQuery(doraRegisterQuery(access));
  const { data } = query;
  const [isEditing, setIsEditing] = useState(false);
  /** The open function's number, or null for a new one. */
  const [editedFunction, setEditedFunction] = useState<{ number: number | null }>();
  const [removedFunction, setRemovedFunction] = useState<DoraFunction>();
  /** The open company or branch, or null for a new one. */
  const [editedUnit, setEditedUnit] = useState<{ number: number | null }>();
  const [removedUnit, setRemovedUnit] = useState<DoraGroupUnit>();
  const download = useMutation({
    mutationFn: downloadDoraRegister,
    onSuccess: () => toast.done(t("downloaded")),
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
      else if (failure instanceof ApiError && failure.code === "export_too_large") toast.failed(t("downloadTooLarge"));
      else toast.failed(t(isServerBusyError(failure) ? "downloadBusy" : "downloadFailed"), { retry: () => download.mutate() });
    },
  });
  const vendors = useMemo(() => [...data?.vendors ?? []].sort((left, right) => missingCount(right) - missingCount(left)), [data]);
  const open = vendors.findIndex(({ id }) => id === route.peekId);
  const groupLabel = t(data?.group.length ? "group" : "entity");
  return (
    <Page
      type="register"
      primaryAction={primaryAction}
      secondaryActions={(
        <>
          {data && data.vendors.length > 0 && (
            <Button variant="secondary" label={t("download")} isLoading={download.isPending} onClick={() => download.mutate()} />
          )}
          {secondaryActions}
        </>
      )}
      toolbar={tabs}
      notice={query.isError ? (
        <PageFailure kind={data ? "refresh" : "load"} announcement="alert" title={t("loadFailed")} onRetry={() => void query.refetch()} />
      ) : undefined}
      overlays={(
        <>
          {overlays}
          <OverlayPresence value={isEditing && data ? data : null}>
            {(register) => (
              <EntityDrawer access={access} register={register} onAccessChange={onAccessChange} onClose={() => setIsEditing(false)} />
            )}
          </OverlayPresence>
          <OverlayPresence value={data && editedFunction ? { data, ...editedFunction } : null}>
            {(edited) => (
              <FunctionDrawer access={access} register={edited.data} number={edited.number} onAccessChange={onAccessChange}
                onClose={() => setEditedFunction(undefined)} />
            )}
          </OverlayPresence>
          {data && removedFunction && (
            <RemoveRow access={access} register={data} row={removedFunction} requestName="dora-function" addButtonId={ADD_FUNCTION_ID} listOf={functionsOf}
              saveList={saveDoraFunctions} onAccessChange={onAccessChange}
              words={{ question: t("removeFunction", { id: `F${removedFunction.number}` }), done: t("functionRemoved"), inUse: t("functionInUse") }}
              onClose={() => setRemovedFunction(undefined)} />
          )}
          <OverlayPresence value={data && editedUnit ? { data, ...editedUnit } : null}>
            {(edited) => (
              <UnitDrawer access={access} register={edited.data} number={edited.number} onAccessChange={onAccessChange}
                onClose={() => setEditedUnit(undefined)} />
            )}
          </OverlayPresence>
          {data && removedUnit && (
            <RemoveRow access={access} register={data} row={removedUnit} requestName="dora-group" addButtonId={ADD_UNIT_ID} listOf={groupOf}
              saveList={saveDoraGroup} onAccessChange={onAccessChange}
              words={{ question: t("removeUnit"), done: t("unitRemoved"), inUse: t("unitInUse") }}
              onClose={() => setRemovedUnit(undefined)} />
          )}
          <OverlayPresence value={vendors[open] ?? null}>
            {(vendor) => (
              <DoraVendorPeek vendor={vendor} previousId={vendors[open - 1]?.id} nextId={open < 0 ? undefined : vendors[open + 1]?.id}
                onStep={onStep} onClose={onClosePeek} onNavigate={onNavigate} />
            )}
          </OverlayPresence>
        </>
      )}
    >
      <ContentStack>
        {query.isPending && <PageSkeleton kind="register" label={t("loading")} />}
        {data && (
          <>
            <RowSections aria-label={t("title")}>
              <RowSection label={groupLabel} count={data.group.length > 0 ? data.group.length + 1 : undefined}
                add={{ id: ADD_UNIT_ID, label: t("addUnit"), onClick: () => setEditedUnit({ number: null }) }}>
                <GroupRows register={data} label={groupLabel} onOpenEntity={() => setIsEditing(true)}
                  onOpen={(number) => setEditedUnit({ number })} onRemove={setRemovedUnit} />
              </RowSection>
              {vendors.length > 0 && (
                <RowSection label={tVendor("vendors")} count={vendors.length}><ProviderTable vendors={vendors} route={route} /></RowSection>
              )}
            </RowSections>
            {data.vendors.length === 0 && <EmptyState variant="first-use" headingLevel={2}>{t("empty")}</EmptyState>}
            {data.withoutContract.length > 0 && (
              <FoldedRows label={t("withoutContract", { count: data.withoutContract.length, number: formatInlineCount(data.withoutContract.length) })}
                defaultIsOpen={data.vendors.length === 0}>
                <Rows aria-label={t("withoutContractList")}>{data.withoutContract.map((vendor) => (
                  <ListRow key={vendor.id} title={<VendorName vendor={vendor}>{vendor.name}</VendorName>} href={vendorHref(vendor.id, null, "ictContracts")} />
                ))}</Rows>
              </FoldedRows>
            )}
            <RowSections aria-label={t("functions")}>
              <RowSection label={t("functions")} count={data.functions.length}
                add={{ id: ADD_FUNCTION_ID, label: t("addFunction"), onClick: () => setEditedFunction({ number: null }) }}>
                {data.functions.length > 0
                  ? <FunctionRows register={data} onOpen={(number) => setEditedFunction({ number })} onRemove={setRemovedFunction} />
                  : <EmptyState variant="first-use" headingLevel={3}>{t("noFunctions")}</EmptyState>}
              </RowSection>
            </RowSections>
            {data.vendors.length > 0 && <Text as="p" type="supporting" color="secondary">{t("limit")}</Text>}
          </>
        )}
      </ContentStack>
    </Page>
  );
}
