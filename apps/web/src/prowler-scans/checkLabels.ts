import { formatInlineCount, translate } from "../i18n/securityOperations";
import type { MultiSelectorOptionData, MultiSelectorSection } from "@astryxdesign/core/MultiSelector";
import type { ProwlerCatalogCheckView } from "./prowlerRegisterTransport";

const AWS_SERVICE_LABELS: Readonly<Record<string, string>> = {
  accessanalyzer: "Access Analyzer",
  acm: "ACM",
  apigateway: "API Gateway",
  athena: "Athena",
  autoscaling: "Auto Scaling",
  awslambda: "Lambda",
  backup: "Backup",
  bedrock: "Bedrock",
  cloudfront: "CloudFront",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  codebuild: "CodeBuild",
  cognito: "Cognito",
  config: "Config",
  documentdb: "DocumentDB",
  dynamodb: "DynamoDB",
  ec2: "EC2",
  ecr: "ECR",
  ecs: "ECS",
  efs: "EFS",
  eks: "EKS",
  elasticache: "ElastiCache",
  elb: "ELB",
  elbv2: "ELBv2",
  emr: "EMR",
  firehose: "Firehose",
  glue: "Glue",
  guardduty: "GuardDuty",
  iam: "IAM",
  inspector2: "Inspector",
  kms: "KMS",
  macie: "Macie",
  neptune: "Neptune",
  opensearch: "OpenSearch",
  organizations: "Organizations",
  rds: "RDS",
  redshift: "Redshift",
  route53: "Route 53",
  s3: "S3",
  secretsmanager: "Secrets Manager",
  securityhub: "Security Hub",
  ses: "SES",
  shield: "Shield",
  sns: "SNS",
  sqs: "SQS",
  ssm: "SSM",
  stepfunctions: "Step Functions",
  vpc: "VPC",
  waf: "WAF",
  wafv2: "WAFv2",
  workspaces: "WorkSpaces",
};

const WORD_CASING: Readonly<Record<string, string>> = {
  accessanalyzer: "Access Analyzer",
  acl: "ACL",
  acls: "ACLs",
  alb: "ALB",
  ami: "AMI",
  amis: "AMIs",
  api: "API",
  apigateway: "API Gateway",
  arn: "ARN",
  aws: "AWS",
  awslambda: "Lambda",
  cidr: "CIDR",
  cis: "CIS",
  cloudfront: "CloudFront",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  cmk: "CMK",
  db: "DB",
  dns: "DNS",
  documentdb: "DocumentDB",
  dynamodb: "DynamoDB",
  ebs: "EBS",
  ec2: "EC2",
  ecr: "ECR",
  ecs: "ECS",
  efs: "EFS",
  eks: "EKS",
  elasticache: "ElastiCache",
  elb: "ELB",
  elbv2: "ELBv2",
  emr: "EMR",
  guardduty: "GuardDuty",
  http: "HTTP",
  https: "HTTPS",
  iam: "IAM",
  id: "ID",
  ids: "IDs",
  imdsv2: "IMDSv2",
  ip: "IP",
  kms: "KMS",
  mfa: "MFA",
  nlb: "NLB",
  ocsf: "OCSF",
  opensearch: "OpenSearch",
  pitr: "PITR",
  rdp: "RDP",
  rds: "RDS",
  route53: "Route 53",
  s3: "S3",
  secretsmanager: "Secrets Manager",
  securitygroup: "security group",
  securitygroups: "security groups",
  securityhub: "Security Hub",
  ses: "SES",
  sns: "SNS",
  sql: "SQL",
  sqs: "SQS",
  ssh: "SSH",
  ssl: "SSL",
  ssm: "SSM",
  tcp: "TCP",
  tls: "TLS",
  udp: "UDP",
  url: "URL",
  urls: "URLs",
  vpc: "VPC",
  waf: "WAF",
  wafv2: "WAFv2",
};

/** Formats an AWS service slug (e.g. `awslambda`, `securityhub`) as a readable AWS service name. */
export function formatAwsServiceName(service: string): string {
  const key = service.trim().toLowerCase();
  const known = AWS_SERVICE_LABELS[key];
  if (known) return known;
  return key
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => WORD_CASING[part] ?? (part.charAt(0).toUpperCase() + part.slice(1)))
    .join(" ");
}

/** Formats a Prowler snake_case check ID into a readable plain-language title. */
export function formatProwlerCheckTitle(checkId: string): string {
  const rawParts = checkId.trim().toLowerCase().split("_").filter(Boolean);
  if (rawParts.length === 0) return checkId;

  const words: string[] = [];
  for (let i = 0; i < rawParts.length; i += 1) {
    const part = rawParts[i]!;
    const next = rawParts[i + 1];
    if (part === "multi" && next === "region") {
      words.push("multi-region");
      i += 1;
      continue;
    }
    if (part === "account" && next === "level") {
      words.push("account-level");
      i += 1;
      continue;
    }
    if (part === "bucket" && next === "level") {
      words.push("bucket-level");
      i += 1;
      continue;
    }
    words.push(WORD_CASING[part] ?? part);
  }

  const joined = words.join(" ");
  if (joined.length === 0) return checkId;
  return joined.charAt(0).toUpperCase() + joined.slice(1);
}

export type ProwlerCheckDisplay = {
  checkId: string;
  title: string;
  serviceLabel: string;
  detail: string;
};

/**
 * Builds service-grouped `MultiSelector` options for Prowler checks, placing plain-language check
 * titles first while keeping the check ID searchable and shown as secondary metadata.
 */
export function buildProwlerCheckOptionGroups(
  checks: readonly ProwlerCatalogCheckView[],
  expectedChecks: readonly string[],
): {
  options: MultiSelectorSection[];
  displayById: Map<string, ProwlerCheckDisplay>;
} {
  const other = translate("prowler.editSettings.other");
  const displayById = new Map<string, ProwlerCheckDisplay>();
  const byService = new Map<string, Array<{ title: string; option: MultiSelectorOptionData }>>();

  for (const check of checks) {
    const title = formatProwlerCheckTitle(check.prowlerCheckId);
    const serviceLabel = formatAwsServiceName(check.service);
    const id = check.prowlerCheckId;
    const scope = check.scopeKind === "global"
      ? translate("prowler.editSettings.global")
      : translate("prowler.editSettings.regional");
    const count = check.matchedControls.length;
    const detail = count > 0
      ? translate("prowler.editSettings.checkControls", { id, scope, count, value: formatInlineCount(count) })
      : translate("prowler.editSettings.checkDetail", { id, scope });

    displayById.set(check.prowlerCheckId, {
      checkId: check.prowlerCheckId,
      title,
      serviceLabel,
      detail,
    });

    const list = byService.get(serviceLabel) ?? [];
    list.push({
      title,
      option: {
        value: check.prowlerCheckId,
        label: translate("prowler.editSettings.checkOption", { title, id }),
      },
    });
    byService.set(serviceLabel, list);
  }

  for (const checkId of expectedChecks) {
    if (displayById.has(checkId)) continue;
    const title = formatProwlerCheckTitle(checkId);
    const serviceLabel = other;
    displayById.set(checkId, {
      checkId,
      title,
      serviceLabel,
      detail: checkId,
    });
    const list = byService.get(serviceLabel) ?? [];
    list.push({
      title,
      option: {
        value: checkId,
        label: translate("prowler.editSettings.checkOption", { title, id: checkId }),
      },
    });
    byService.set(serviceLabel, list);
  }

  const options: MultiSelectorSection[] = [...byService.entries()]
    .sort(([a], [b]) => {
      if (a === other) return 1;
      if (b === other) return -1;
      return a.localeCompare(b);
    })
    .map(([serviceLabel, items]) => ({
      type: "section",
      title: serviceLabel,
      options: items
        .sort((a, b) => a.title.localeCompare(b.title))
        .map((item) => item.option),
    }));

  return { options, displayById };
}
