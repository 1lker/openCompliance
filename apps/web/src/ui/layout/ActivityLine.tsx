import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "./activity-line.css";

/** Keep the timestamp whole and let the actor and event links share the remaining space. */
export function ActivityLine({ actor, children, time }: {
  actor: ReactNode;
  children: ReactNode;
  time: ReactNode;
}) {
  return (
    <div className="oc-activity-line">
      <div className="oc-activity-actor">{actor}</div>
      <Text type="supporting" color="secondary" className="oc-activity-event">{children}</Text>
      <Text type="supporting" color="secondary" hasTabularNumbers>{time}</Text>
    </div>
  );
}
