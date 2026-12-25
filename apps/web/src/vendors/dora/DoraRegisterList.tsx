import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { useActionToast } from "../../ui/feedback";
import { ContentStack, FoldedRows, InlineFacts, ListRow, Page, PageFailure, Rows, RowSection, RowSections, TightStack } from "../../ui/layout";
import { Mark } from "../../ui/marks/Mark";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { EmptyState } from "../../ui/states/EmptyState";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { vendorMark } from "../catalog";
import { formatInlineCount } from "../labels";
import { vendorHref } from "../route";
import { countryName } from "./choices";
import { EntityDrawer } from "./EntityDrawer";
import { MissingFacts } from "./MissingFacts";
import { doraRegisterQuery } from "./queries";
import { downloadDoraRegister, type DoraRegister, type DoraRegisterVendor } from "./transport";

const missingContracts = ({ contracts }: DoraRegisterVendor) => contracts.filter(({ missing }) => missing.length > 0);
const lacksFacts = (vendor: DoraRegisterVendor) => vendor.missing.length > 0 || missingContracts(vendor).length > 0;

/** One vendor, open at the part of its record that lacks something. */
function VendorRow({ vendor }: { vendor: DoraRegisterVendor }) {
  const { t } = useTranslation("dora-register");
  const mark = vendorMark(vendor.catalogVendorId);
  const contracts = missingContracts(vendor);
  const count = vendor.contracts.length;
  return (
    <ListRow
      title={<Mark kind={mark?.kind ?? "vendor"} id={mark?.id ?? null} lazy placeholder>{vendor.name}</Mark>}
      href={vendorHref(vendor.id, null, contracts.length === 0 && vendor.missing.length > 0 ? "ictProvider" : "ictContracts")}
      meta={count > 0 ? <InlineFacts items={[t("contracts", { count, number: formatInlineCount(count) })]} /> : undefined}
      body={lacksFacts(vendor) ? (
        <TightStack>
          {vendor.missing.length > 0 && <MissingFacts gaps={vendor.missing} of={t("provider")} />}
          {contracts.map(({ reference, missing }) => <MissingFacts key={reference} gaps={missing} of={reference} />)}
        </TightStack>
      ) : undefined}
    />
  );
}

function EntityRow({ register, onOpen }: { register: DoraRegister; onOpen: () => void }) {
  const { t } = useTranslation("dora-register");
  const { entity, entityMissing } = register;
  const facts = [
    ...(entity.kind ? [t(`entityKinds.${entity.kind}`)] : []),
    ...(entity.country ? [countryName(entity.country)] : []),
    ...(entity.lei ? [entity.lei] : []),
  ];
  return (
    <ListRow title={entity.name ?? t("unnamedEntity")} onActivate={onOpen} wrapMeta
      meta={facts.length > 0 ? <InlineFacts items={facts} /> : undefined}
      body={entityMissing.length > 0 ? <MissingFacts gaps={entityMissing} /> : undefined} />
  );
}

/**
 * The register of information DORA asks for: the entity that keeps it, the vendors with a contract for ICT services
 * and what each still lacks. It states what is missing, never whether the register would be accepted.
 */
export function DoraRegisterList({ access, tabs, primaryAction, secondaryActions, overlays, onAccessChange }: {
  access: WorkspaceAccess;
  tabs: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  overlays?: ReactNode;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("dora-register");
  const toast = useActionToast();
  const query = useQuery(doraRegisterQuery(access));
  const { data } = query;
  const [isEditing, setIsEditing] = useState(false);
  const download = useMutation({
    mutationFn: downloadDoraRegister,
    onSuccess: () => toast.done(t("downloaded")),
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure);
      else toast.failed(t("downloadFailed"), { retry: () => download.mutate() });
    },
  });
  const incomplete = data?.vendors.filter(lacksFacts) ?? [];
  const filled = data?.vendors.filter((vendor) => !lacksFacts(vendor)) ?? [];
  const group = (label: string, vendors: readonly DoraRegisterVendor[]) => vendors.length > 0 && (
    <RowSection label={label} count={vendors.length}>
      <Rows aria-label={label}>{vendors.map((vendor) => <VendorRow key={vendor.id} vendor={vendor} />)}</Rows>
    </RowSection>
  );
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
        </>
      )}
    >
      <ContentStack>
        {query.isPending && <PageSkeleton kind="register" label={t("loading")} />}
        {data && (
          <>
            <RowSections aria-label={t("title")}>
              <RowSection label={t("entity")}>
                <Rows aria-label={t("entity")}><EntityRow register={data} onOpen={() => setIsEditing(true)} /></Rows>
              </RowSection>
              {group(t("factsMissing"), incomplete)}
              {group(t("nothingMissing"), filled)}
            </RowSections>
            {data.vendors.length === 0 && <EmptyState variant="first-use" headingLevel={2}>{t("empty")}</EmptyState>}
            {data.withoutContract.length > 0 && (
              <FoldedRows label={t("withoutContract", { count: data.withoutContract.length, number: formatInlineCount(data.withoutContract.length) })}
                defaultIsOpen={data.vendors.length === 0}>
                <Rows aria-label={t("withoutContractList")}>{data.withoutContract.map((vendor) => <VendorRow key={vendor.id} vendor={vendor} />)}</Rows>
              </FoldedRows>
            )}
            {data.vendors.length > 0 && <Text as="p" type="supporting" color="secondary">{t("limit")}</Text>}
          </>
        )}
      </ContentStack>
    </Page>
  );
}
