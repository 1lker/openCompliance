import { Activity, Bug, Cloud, Code, Database, Eye, FileText, Key, Lock, Server, Shield, Users, type LucideIcon } from "lucide-react";
import type { CommitmentIcon } from "./types";

/**
 * The pictures a security commitment's card can carry, in the order the operator picks from. None is a check mark:
 * a card states what the organisation says and confirms nothing.
 */
export const COMMITMENT_ICONS: Readonly<Record<CommitmentIcon, LucideIcon>> = {
  shield: Shield,
  lock: Lock,
  key: Key,
  eye: Eye,
  server: Server,
  database: Database,
  cloud: Cloud,
  code: Code,
  bug: Bug,
  people: Users,
  document: FileText,
  monitoring: Activity,
};

export const COMMITMENT_ICON_NAMES = Object.keys(COMMITMENT_ICONS) as CommitmentIcon[];

export function isCommitmentIcon(value: unknown): value is CommitmentIcon {
  return typeof value === "string" && Object.hasOwn(COMMITMENT_ICONS, value);
}
