export const ISM_1660_POLICY_NAME = "OpenComplianceAppControlLoggingReadOnly";

export const ISM_1660_RULE_ID = "aws-cloudwatch-app-control-event-logging";

/**
 * Verbatim optional scoped inline IAM policy from `docs/connector-setup.md`
 * for ISM-1660 application control CloudWatch logging.
 */
export const ISM_1660_SCOPED_POLICY = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadCloudWatchAgentAppControlConfig",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter"
      ],
      "Resource": "arn:aws:ssm:<region>:<account-id>:parameter/<parameter-name>"
    },
    {
      "Sid": "ReadAppControlLogEvents",
      "Effect": "Allow",
      "Action": [
        "logs:FilterLogEvents"
      ],
      "Resource": "arn:aws:logs:<region>:<account-id>:log-group:<log-group-name>:*"
    }
  ]
}`;
