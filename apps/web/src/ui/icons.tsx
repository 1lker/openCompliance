import { registerIcons } from "@astryxdesign/core/Icon";
import {
  Archive,
  ArchiveX,
  Ban,
  BookOpen,
  Briefcase,
  Bug,
  CalendarCheck,
  CalendarCheck2,
  CalendarClock,
  CalendarMinus,
  CalendarOff,
  CalendarX,
  CircleAlert,
  CircleDashed,
  CircleDot,
  CircleSlash,
  CircleStop,
  ClipboardList,
  Eye,
  FileCheck,
  FileText,
  Gavel,
  History,
  Hourglass,
  House,
  ListChecks,
  MailCheck,
  MailMinus,
  PencilLine,
  Plug,
  Replace,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Stamp,
  Undo2,
  Unplug,
  UserX,
} from "lucide-react";

const iconProps = { size: "1em", "aria-hidden": true } as const;

/**
 * Astryx ships a small set of semantic glyphs; navigation and statuses need
 * one per destination or state. The app registers its own namespaced keys from
 * the Lucide family the Neutral theme draws from.
 */
const ocIcons = {
  "oc:home": <House {...iconProps} />,
  "oc:evidence": <FileCheck {...iconProps} />,
  "oc:controls": <ShieldCheck {...iconProps} />,
  "oc:frameworks": <BookOpen {...iconProps} />,
  "oc:risks": <ShieldAlert {...iconProps} />,
  "oc:policies": <FileText {...iconProps} />,
  "oc:applicability": <ListChecks {...iconProps} />,
  "oc:audits": <Briefcase {...iconProps} />,
  "oc:findings": <Bug {...iconProps} />,
  "oc:settings": <Settings {...iconProps} />,
  "oc:tasks": <ClipboardList {...iconProps} />,
  "oc:noOwner": <UserX {...iconProps} />,
  "oc:notApplicable": <CircleSlash {...iconProps} />,
  "oc:notRun": <CircleDashed {...iconProps} />,
  "oc:draft": <PencilLine {...iconProps} />,
  "oc:inReview": <Eye {...iconProps} />,
  "oc:approved": <Stamp {...iconProps} />,
  "oc:inForce": <Gavel {...iconProps} />,
  "oc:superseded": <Replace {...iconProps} />,
  "oc:active": <CircleDot {...iconProps} />,
  "oc:ended": <CircleStop {...iconProps} />,
  "oc:revoked": <Ban {...iconProps} />,
  "oc:retired": <Archive {...iconProps} />,
  "oc:withdrawn": <Undo2 {...iconProps} />,
  "oc:dismissed": <ArchiveX {...iconProps} />,
  "oc:periodEnded": <CalendarOff {...iconProps} />,
  "oc:evidenceCurrent": <CalendarCheck2 {...iconProps} />,
  "oc:evidenceNeverProvided": <CalendarMinus {...iconProps} />,
  "oc:periodCovered": <CalendarCheck {...iconProps} />,
  "oc:periodNotCovered": <CalendarX {...iconProps} />,
  "oc:periodOpen": <CalendarClock {...iconProps} />,
  "oc:connected": <Plug {...iconProps} />,
  "oc:notConnected": <Unplug {...iconProps} />,
  "oc:needsAttention": <CircleAlert {...iconProps} />,
  "oc:coverageCurrent": <CalendarCheck {...iconProps} />,
  "oc:coverageBehind": <History {...iconProps} />,
  "oc:coverageNotStarted": <CalendarClock {...iconProps} />,
  "oc:sent": <MailCheck {...iconProps} />,
  "oc:queued": <Hourglass {...iconProps} />,
  "oc:notSent": <MailMinus {...iconProps} />,
} as const;

export type OcIconName = keyof typeof ocIcons;

export const OC_ICON_NAMES = Object.keys(ocIcons) as OcIconName[];

registerIcons(ocIcons);
