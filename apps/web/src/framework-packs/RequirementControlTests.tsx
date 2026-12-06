import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useLayoutEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { coverageHref } from "../connector-coverage/display";
import { providerDisplay } from "../connectors/providerDisplay";
import { bounded } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { Mark } from "../ui/marks/Mark";
import { packKeys } from "./queries";
import { readControlTests, type PackKey } from "./transport";

/**
 * The tests of the controls mapped to a requirement, apart from its automated tests: a test supports a
 * requirement only through its own mapping, so these never count for it. Nothing shows while there are none.
 */
export default function RequirementControlTests({ access, pack, identifier, controlIds, onAccessChange }: {
  access: WorkspaceAccess;
  pack: PackKey;
  identifier: string;
  controlIds: string[];
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: packKeys.controlTests(access, pack, identifier, controlIds),
    queryFn: ({ signal }) => readControlTests(access, pack, identifier, bounded(signal)),
    enabled: controlIds.length > 0,
  });
  const failure = query.error;
  // Only a session that ended or lost its role is the workspace's business; tests that cannot be read
  // leave the requirement without this section.
  const sessionEnded = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
  useLayoutEffect(() => {
    if (sessionEnded) onAccessChange(failure);
  }, [failure, onAccessChange, sessionEnded]);
  const tests = controlIds.length > 0 && !failure ? query.data ?? [] : [];
  if (tests.length === 0) return null;
  return (
    <VStack as="section" gap={2} aria-labelledby="framework-control-tests-heading">
      <VStack gap={0.5}>
        <Heading id="framework-control-tests-heading" level={4}>Tests of mapped controls</Heading>
        <Text type="supporting" color="secondary">
          They check controls mapped here. They do not count as automated tests of this requirement.
        </Text>
      </VStack>
      <VStack gap={3} as="ul">
        {tests.map((test) => (
          <VStack gap={1} as="li" key={test.ruleId}>
            <Mark kind="connector" id={test.provider}>
              <Text>
                <Link href={coverageHref(test.provider)} hasUnderline>{providerDisplay[test.provider].label}</Link>
                {" · "}{test.title}
              </Text>
            </Mark>
            <Text type="supporting">
              Checks{" "}
              {test.controls.map((control, index) => (
                <Fragment key={control.controlId}>
                  {index > 0 && ", "}
                  <Link href={workspaceHref("controls", { control: control.controlId })} hasUnderline>{control.title}</Link>
                </Fragment>
              ))}
            </Text>
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}
