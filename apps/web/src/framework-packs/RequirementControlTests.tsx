import { PeekBand } from "../ui/overlay/ResultCard";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectionStatus, coverageHref } from "../connector-coverage/display";
import { useConnectorCoverage } from "../connector-coverage/useConnectorCoverage";
import { providerDisplay } from "../connectors/providerDisplay";
import { controlRecordHref } from "../controls/links";
import { ControlScopeError } from "../controls/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { CommaList, DividerRows, PageFailure, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { packKeys } from "./queries";
import { readControlTests, type PackKey } from "./transport";

/**
 * The tests of the controls mapped to a requirement, apart from its automated tests.
 */
export default function RequirementControlTests({
  access, pack, identifier, controlIds, frameworkLoadedAt, onAccessChange, onFrameworkChanged, canOpenControls = true, peekedControlId, onOpenControl,
}: {
  access: WorkspaceAccess;
  pack: PackKey;
  identifier: string;
  controlIds: string[];
  /** When the page last read the framework, in milliseconds since the epoch. */
  frameworkLoadedAt: number;
  onAccessChange: (error?: ApiError) => void;
  onFrameworkChanged: () => void;
  canOpenControls?: boolean;
  peekedControlId?: string;
  onOpenControl?: (controlId: string, options?: { revision?: number }) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const queryKey = packKeys.controlTests(access, pack, identifier, controlIds);
  const keyHash = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  // The key whose answer named another workspace or member: what it showed is withdrawn and it is not read again.
  const [withdrawn, setWithdrawn] = useState<string>();
  const outOfScope = withdrawn === keyHash;
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => readControlTests(access, pack, identifier, withRequestTimeout(signal)),
    enabled: controlIds.length > 0 && !outOfScope,
  });
  const coverageAccessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const { coverage } = useConnectorCoverage(access, coverageAccessFailure);
  const connectorStateByProvider = new Map(
    (coverage?.connectors ?? []).map((connector) => [connector.provider, connectionStatus(connector)]),
  );

  const failure = query.error;
  // An answer for another workspace or member, or a session that ended or lost its role, is the workspace's
  // business, and a framework or requirement that is gone or inactive is the page's; any other failure is this
  // section's, and reading again may mend it.
  const scopeChanged = failure instanceof ControlScopeError;
  const sessionEnded = isAuthError(failure);
  const frameworkChanged = failure instanceof ApiError && (failure.status === 404 || failure.status === 409);
  useLayoutEffect(() => {
    if (scopeChanged) {
      setWithdrawn(keyHash);
      void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
      queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
      onAccessChange();
    } else if (frameworkChanged) onFrameworkChanged();
  }, [frameworkChanged, keyHash, onAccessChange, onFrameworkChanged, queryClient, scopeChanged]);
  // The page read the framework again after this section handed it over: read the tests again too.
  const { refetch, errorUpdatedAt } = query;
  useEffect(() => {
    if (frameworkChanged && frameworkLoadedAt > errorUpdatedAt) void refetch();
  }, [errorUpdatedAt, frameworkChanged, frameworkLoadedAt, refetch]);
  if (controlIds.length === 0 || outOfScope || scopeChanged || sessionEnded || frameworkChanged) return null;
  const tests = query.data?.length ? query.data : undefined;
  if (!tests && !failure) return null;
  return (
    <PeekBand title={t("testsOfMappedControls")} headingId="framework-control-tests-heading">
      {failure && (tests ? (
        <PageFailure
          kind="refresh"
          title={t("couldNotRefreshTheTestsOfMappedControls")}
          loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <PageFailure
          kind="load"
          title={t("couldNotLoadTheTestsOfMappedControls")}
          onRetry={() => void query.refetch()}
        />
      ))}
      {tests && (
        <DividerRows>
          {tests.map((test) => {
            const connection = connectorStateByProvider.get(test.provider);
            return (
              <TightStack key={test.ruleId}>
                <Mark kind="connector" id={test.provider}>
                  <Text>
                    <Link href={coverageHref(test.provider)} color="inherit">{providerDisplay[test.provider].label}</Link>
                  </Text>
                </Mark>
                <Text type="supporting" color="secondary">{testTitle(test.title)}</Text>
                {connection && (
                  <ConnectorHealthText state={connection.health} reason={connection.detail} size="supporting" />
                )}
                <Text type="supporting" color="secondary">
                  {t("checks")}{" "}
                  <CommaList>
                    {test.controls.map((control) => (
                      <Fragment key={control.controlId}>
                        {canOpenControls ? (
                          <Link
                            href={controlRecordHref(control.controlId, { revision: control.controlRevision })}
                            type="inherit"
                            color="inherit"
                            aria-current={peekedControlId === control.controlId ? "true" : undefined}
                            onClick={onOpenControl ? (event) => {
                              if (!isPlainLinkClick(event)) return;
                              event.preventDefault();
                              onOpenControl(control.controlId, { revision: control.controlRevision });
                            } : undefined}
                          >
                            {control.title}
                          </Link>
                        ) : control.title}
                      </Fragment>
                    ))}
                  </CommaList>
                </Text>
              </TightStack>
            );
          })}
        </DividerRows>
      )}
    </PeekBand>
  );
}
