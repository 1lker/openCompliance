import { frameworkGroup } from "./frameworkFamilies";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DividerRows, FoldedRows, Region, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { packHref } from "./pack-display";
import { packKeys } from "./queries";
import { readCrosswalks, type PackKey, type RequirementCrosswalks as Crosswalks } from "./transport";

type Linked = Crosswalks["linked"][number];

/**
 * Linked requirements grouped by framework: frameworks active in this workspace first, each part keeping the order
 * the API gives.
 */
function byFramework(linked: Linked[]) {
  const groups: { key: string; framework: string; name: string; active: boolean; items: Linked[] }[] = [];
  for (const item of linked) {
    const key = `${item.framework}/${item.edition}`;
    const group = groups.find((existing) => existing.key === key);
    if (group) group.items.push(item);
    else {
      // One part of a framework shipped in parts reads as `SOC 2 · Availability`.
      const named = frameworkGroup(item.framework, item.name);
      const name = named.part ? `${named.name} · ${named.part}` : item.name;
      groups.push({ key, framework: item.framework, name, active: item.active, items: [item] });
    }
  }
  return [...groups.filter((group) => group.active), ...groups.filter((group) => !group.active)];
}

function plural(count: number) {
  return count === 1 ? "1 requirement" : `${count} requirements`;
}

/**
 * The requirements of other shipped frameworks that the publishers' own crosswalks link to this one, with the
 * controls mapped to them. Information only: a linked requirement never counts for this one, so a person maps a
 * control here when it fits.
 */
export default function RequirementCrosswalks({ access, pack, identifier, controlIds, onAccessChange }: {
  access: WorkspaceAccess;
  pack: PackKey;
  identifier: string;
  controlIds: string[];
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: packKeys.crosswalks(access, pack, identifier, controlIds),
    queryFn: ({ signal }) => readCrosswalks(access, pack, identifier, withRequestTimeout(signal)),
    enabled: pack.origin === "shipped",
  });
  const failure = query.error;
  const sessionEnded = isAuthError(failure);
  useEffect(() => {
    if (sessionEnded && failure instanceof ApiError) onAccessChange(failure);
  }, [failure, onAccessChange, sessionEnded]);
  // A framework or requirement that is gone or inactive is the page's to show.
  const pageMatter = failure instanceof ApiError && (failure.status === 404 || failure.status === 409);
  if (pack.origin !== "shipped" || sessionEnded || pageMatter) return null;
  // Information only: a read that fails shows nothing rather than a failure beside the requirement.
  const data = query.data;
  if (!data || data.linked.length === 0) return null;

  return (
    <Region title="Linked in other frameworks" level={3} headingId="framework-crosswalks-heading"
      description="From the publishers' own mappings. For information only: a linked requirement never counts as met here.">
      <>
          <DividerRows aria-label="Linked requirements">
            {byFramework(data.linked).map((group) => (
              <TightStack key={group.key}>
                <Mark kind="framework" id={group.framework}>
                  <Text weight="semibold">{group.name}</Text>
                </Mark>
                {!group.active && (
                  <>
                    <Text type="supporting" color="secondary">Not active in this workspace</Text>
                    {/* An inactive framework can link dozens of requirements; they stay folded below the active ones. */}
                    <FoldedRows label={`Show ${plural(group.items.length)}`}>
                      <TightStack>
                        {group.items.map((item) => <Text key={item.identifier}>{item.identifier} {item.title}</Text>)}
                      </TightStack>
                    </FoldedRows>
                  </>
                )}
                {group.active && group.items.map((item) => (
                  <TightStack key={item.identifier}>
                    <Text>
                      <Link href={packHref({ origin: "shipped", framework: item.framework, edition: item.edition }, item.identifier)}>
                        {item.identifier} {item.title}
                      </Link>
                    </Text>
                    <Text type="supporting" color="secondary">
                        {item.controls.length === 0 ? "No control mapped" : (
                          <>
                            Mapped:{" "}
                            {item.controls.map((control, index) => (
                              <Fragment key={control.controlId}>
                                {index > 0 && ", "}
                                <Link href={controlRecordHref(control.controlId)} type="inherit" color="inherit">{control.title}</Link>
                              </Fragment>
                            ))}
                          </>
                        )}
                      </Text>
                  </TightStack>
                ))}
              </TightStack>
            ))}
          </DividerRows>
          <TightStack>
            {data.sources.map((source) => (
              <Text key={source.sourceUrl + source.title} type="supporting" color="secondary">
                {/* The link names no title: a long title wrapped inside an external link breaks the line apart. */}
                {source.publisher}, {source.title}. {source.note} {source.licence}{" "}
                <Link href={source.sourceUrl} type="inherit" color="inherit" isExternalLink
                  aria-label={`Source: ${source.title}`}>Source</Link>
              </Text>
            ))}
          </TightStack>
      </>
    </Region>
  );
}
