import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { coverageHref } from "../connector-coverage/display";
import { providerDisplay } from "../connectors/providerDisplay";
import { controlHref } from "../controls/links";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { Mark } from "../ui/marks/Mark";
import { packKeys } from "./queries";
import { readControlTests, type PackKey } from "./transport";

/**
 * The tests of the controls mapped to a requirement, apart from its automated tests: a test supports a
 * requirement only through its own mapping, so these never count for it. Nothing shows while no control is
 * mapped, while the mapped controls have no such test, once the session lost its access or the answer was for
 * another workspace or member, or once the framework or requirement is gone or inactive, which
 * `onFrameworkChanged` then reads again; the tests are read again once it has.
 */
export default function RequirementControlTests({
  access, pack, identifier, controlIds, frameworkLoadedAt, onAccessChange, onFrameworkChanged,
}: {
  access: WorkspaceAccess;
  pack: PackKey;
  identifier: string;
  controlIds: string[];
  /** When the page last read the framework, in milliseconds since the epoch. */
  frameworkLoadedAt: number;
  onAccessChange: (error?: ApiError) => void;
  onFrameworkChanged: () => void;
}) {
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
    queryFn: ({ signal }) => readControlTests(access, pack, identifier, bounded(signal)),
    enabled: controlIds.length > 0 && !outOfScope,
  });
  const failure = query.error;
  // An answer for another workspace or member, or a session that ended or lost its role, is the workspace's
  // business, and a framework or requirement that is gone or inactive is the page's; any other failure is this
  // section's, and reading again may mend it.
  const scopeChanged = failure instanceof ControlScopeError;
  const sessionEnded = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
  const frameworkChanged = failure instanceof ApiError && (failure.status === 404 || failure.status === 409);
  useLayoutEffect(() => {
    if (scopeChanged) {
      setWithdrawn(keyHash);
      void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
      queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
      onAccessChange();
    } else if (sessionEnded) onAccessChange(failure);
    else if (frameworkChanged) onFrameworkChanged();
  }, [failure, frameworkChanged, keyHash, onAccessChange, onFrameworkChanged, queryClient, scopeChanged, sessionEnded]);
  // The page read the framework again after this section handed it over: read the tests again too.
  const { refetch, errorUpdatedAt } = query;
  useEffect(() => {
    if (frameworkChanged && frameworkLoadedAt > errorUpdatedAt) void refetch();
  }, [errorUpdatedAt, frameworkChanged, frameworkLoadedAt, refetch]);
  if (controlIds.length === 0 || outOfScope || scopeChanged || sessionEnded || frameworkChanged) return null;
  const tests = query.data?.length ? query.data : undefined;
  if (!tests && !failure) return null;
  const retry = <Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />;
  return (
    <VStack as="section" gap={2} aria-labelledby="framework-control-tests-heading">
      <VStack gap={0.5}>
        <Text id="framework-control-tests-heading" type="label" weight="semibold">Tests of mapped controls</Text>
        <Text type="supporting" color="secondary">
          They check controls mapped here. They do not count as automated tests of this requirement.
        </Text>
      </VStack>
      {failure && (tests ? (
        <Banner status="warning" role="status" title="Could not refresh the tests of mapped controls."
          description={<>Showing results loaded <CheckTimestamp value={new Date(query.dataUpdatedAt).toISOString()} />.</>}
          endContent={retry} />
      ) : (
        <Banner status="error" role="alert" title="Could not load the tests of mapped controls." endContent={retry} />
      ))}
      {tests && (
        <VStack gap={3} as="ul">
          {tests.map((test) => (
            <VStack gap={1} as="li" key={test.ruleId}>
              <Mark kind="connector" id={test.provider}>
                <Text>
                  <Link href={coverageHref(test.provider)} hasUnderline>{providerDisplay[test.provider].label}</Link>
                  {" · "}{test.title}
                </Text>
              </Mark>
              <Text type="supporting" color="secondary">
                Checks{" "}
                {test.controls.map((control, index) => (
                  <Fragment key={control.controlId}>
                    {index > 0 && ", "}
                    <Link href={controlHref(control.controlId, control.controlRevision)} type="inherit" hasUnderline>
                      {control.title}
                    </Link>
                  </Fragment>
                ))}
              </Text>
            </VStack>
          ))}
        </VStack>
      )}
    </VStack>
  );
}
