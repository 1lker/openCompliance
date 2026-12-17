//! String keys in successful responses to MCP tools. This is a reviewed
//! classification, not a list derived from the contract at runtime. New
//! strings are withheld until classified, even on a previously known route.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Policy {
    Keep,
    Withhold,
}

// Some names have different meanings in different records. The generic
// walk handles attendees, population rows and sample titles before ordinary
// strings. Device names, serial numbers, controller details, vendor legal
// entities, connector observations, rule subjects and free text stay visible.
#[rustfmt::skip]
const NON_PERSONAL: &[&str] = &[
    "acceptanceCriteria", "accepted", "acceptedAt", "acceptedByMemberId", "access",
    "accessChangeReason", "accessEndsOn", "accessStartsOn", "accountId", "accountSource",
    "acknowledgedAt", "acknowledgedRevisionDigest", "action", "activityId", "actorMemberId",
    "actualAt", "addedAt", "addedReason", "affectedScopeId", "after", "agreementStatement",
    "aiAssistantTool", "algorithm", "alias", "aliasTarget", "annexACitations", "annexACode",
    "annexACodes", "annexATitle", "anonymisedAt", "answer", "answeredAt", "apiTokenName",
    "apiTokenRefusal", "applicability", "applicabilityRationale", "applicabilityStatementId",
    "approvalConditions", "approvalNote", "approvedAt", "approvedByMemberId", "approvedOn",
    "approverMemberId", "archivedAt", "areasCovered", "art19NoticeStatus", "art19NotifiedOn",
    "art19RecipientsNote", "art33Checklist", "art34Checklist", "asOf", "asOfOn", "asked",
    "assessedOn", "assessmentState", "asset", "assigned", "assignedAt", "assignedOn",
    "assigneeMemberId", "assignmentId", "assuranceType", "at", "attemptedAt", "auditDate",
    "auditEngagementId", "auditEngagementTitle", "auditFeedbackId", "auditFeedbackItemTitle",
    "auditId", "auditItemId", "auditTitle", "auditType", "auditedControlIds", "auditorDueOn",
    "auditorFirm", "auditorMemberId", "authorMemberId", "authorRole", "authorityDecidedAt",
    "authorityDecisionReasoning", "authorityNotificationDecision", "authorityNotificationRef",
    "authorityNotifiedAt", "autoApproveDomains", "automatedRule", "awareAt", "basis", "before",
    "body", "brandAccent", "breachTypes", "cadence", "cancelledAt", "cancelledByMemberId",
    "capability", "capturedAt", "capturedByMemberId", "capturedOn", "catalogRuleId",
    "catalogRuleVersion", "catalogVendorId", "categories", "categoriesOfDataSubjects",
    "categoriesOfPersonalData", "category", "certificateExpiresOn", "certificateId",
    "certificateName", "certificateState", "change", "changeRecordId", "changeRecordTitle",
    "changeRecordedAt", "changeReference", "changeType", "changedAt", "changedByMemberId",
    "changedFields", "changedOn", "checkId", "checkTitle", "checkedAt", "checks", "chosenAt",
    "citation", "class", "classification", "clauseRef", "clockState", "closedAt", "closedBy",
    "closedByMemberId", "closedConnectorDisconnectedAt", "closedReason", "closedTimeliness",
    "closureEvidenceDocumentId", "closureEvidenceDocumentTitle", "closureEvidenceNote",
    "closureEvidenceReference", "closureNote", "closureScanBatchId", "code", "collectionRunId",
    "commentId", "completedAt", "completedByMemberId", "completedOn", "completeness",
    "completionNote", "confirmedAt", "connectorDisconnectedAt", "connectorHealth", "containedAt",
    "content", "contentDigest", "contentType", "contentTypes", "contractReference",
    "contractSignedOn", "control", "controlApplicabilityRationale", "controlId", "controlScope",
    "controlTitle", "controllerDetails", "correctedAt", "correctedByMemberId", "correction",
    "correctionOfEntryId", "correctiveAction", "correctiveActions", "country", "coverage",
    "coverageReason", "coverageReasons", "coversFrom", "coversTo", "createdAt", "createdByMemberId",
    "criteria", "csfFunction", "currentState", "customRoleName", "customRuleId", "customRuleTitle",
    "cvssVector", "dataDisposition", "dataShared", "dataSubjectCategories", "dataSubjectsDecidedAt",
    "dataSubjectsDecisionReasoning", "dataSubjectsExemptionBasis",
    "dataSubjectsNotificationDecision", "dataSubjectsNotifiedAt", "dataUsed", "database", "date",
    "dateRead", "deactivatedAt", "deadlineOn", "deadlineRuleSummary", "decidedAs", "decidedAt",
    "decidedByMemberId", "decision", "decisionNotes", "decisionReason", "declineReason",
    "defaultDueOn", "delayReason", "deletedAt", "deletionReason", "deletionTrigger", "description",
    "destination", "destinations", "detail", "details", "detectedAt", "deviceId", "digest",
    "discardedAt", "discoveredOn", "disposition", "dispositionConfirmation", "documentDigest",
    "documentId", "documentReference", "documentTitle", "domain", "dpaExemptionReason",
    "dpaReference", "dpaSignedOn", "dpaUrl", "dpiaStatus", "dpoAdvice", "drawId", "drawnAt",
    "dsrId", "dsrRef", "dsrRequestId", "dueChangeReason", "dueDate", "dueOn", "dueReason",
    "dueState", "duty", "earlierNextBefore", "editedAt", "editedByMemberIds", "edition",
    "effectiveDueOn", "effectiveDueOnAtClose", "effectiveFrom", "effectiveVerdict", "embeddedOrigin",
    "emergencyApprovalDueAt", "emergencyApprovalStatus", "encryptionSecret", "end", "endedAt",
    "endedByMemberId", "endedOn", "endsOn", "engagementId", "engagementState", "engagementTitle",
    "enteredAt", "enteredByMemberId", "entraRosterDecision", "entraRosterExpiresOn",
    "entraRosterReason", "entryId", "entryKind", "entryReason", "event", "eventsNextBefore",
    "evidence", "evidenceAssigneeMemberId", "evidenceCadence", "evidenceClass", "evidenceDate",
    "evidenceInterval", "evidenceOn", "evidenceRequestId", "evidenceRequestPrompt",
    "evidenceReviewed", "evidenceRevisionDigest", "exceptionId", "exceptionReason",
    "exceptionReasonCode", "excludedAt", "excludedByMemberId", "excludedReason", "exclusionReason", "executionStatus",
    "exerciseType", "expectedChecks", "expectedRegions", "expectedServices", "expiresAt",
    "expiresOn", "exportedAt", "extendedDueOn", "extensionNoticeDueOn", "extensionNotifiedOn",
    "extensionReason", "externalCode", "externalFindingId", "externalFindingTitle", "externalKey",
    "externalRef", "failedAt", "failsWhen", "faviconUrl", "feedbackId", "fetchedAt", "field",
    "file", "fileName", "findingId", "findingTitle", "findingUid", "firstSeenAt", "fixedAt",
    "followUpId", "followUpRequestId", "foundAt", "framework", "frameworkCodes", "frameworkName",
    "frameworks", "freshnessAtImport", "from", "fromDueOn", "fromState", "generatedAt",
    "githubRepositoryName", "googleRosterDecision", "googleRosterReason", "grade", "group", "groups",
    "guidance", "health", "heldSince", "help", "hiddenSections", "high", "historyNextBefore", "holderMemberId",
    "howToFix", "icon", "id", "identifier", "identityVerificationMethod", "identityVerificationStatus",
    "identityVerifiedOn", "impact", "implementationNotes", "implementationStatus", "implementedAt",
    "importBatchId", "importKey", "importedAt", "importedByMemberId", "inScopeFrom", "incidentId",
    "incidentReference", "incidentTitle", "independenceAcknowledgedAt",
    "independenceConflictControlIds", "independenceConflictReason", "independenceNote", "inherent",
    "initialDueOn", "installationId", "insufficientWhen", "intakeChannel", "internalAuditFindingId",
    "internalAuditId", "internalAuditIds", "internalAuditTitle", "internalDueOn",
    "internalDueState", "interval", "invitedAt", "invitedByMemberId", "ismsObjectiveTitle",
    "iso27001SoaTitle", "issuedAt", "issuedByMemberId", "itemId", "itemKey", "itemKind", "joinedOn",
    "judgedOn", "justification", "key", "keyFingerprint", "kind", "label", "language",
    "lastActiveAt", "lastActivity", "lastCompleteRunAt", "lastDay", "lastDownloadedAt",
    "lastHeldAt", "lastPublishedAt", "lastRemindedAt", "lastReviewed", "lastReviewedAt", "lastReviewedOn",
    "lastRunAt", "lastSeenAt", "latestCheckAt", "latestCheckResult", "latestExpiresAt",
    "latestFailedCheckAt", "latestOpenRoundId", "latestOutcome", "latestPeriodId",
    "latestReportedAt", "leftAt", "leftOn", "legalBasis", "legalBasisNotes", "legalEntity",
    "lessonsLearned", "libraryItemId", "licence", "licenceNote", "lifecycle", "likelihood",
    "likelyConsequences", "linkId", "linkIssuedAt", "linkPath", "linkedAt", "linkedByMemberId",
    "linkedCheckIds", "linkedControlIds", "linkedTicketRef", "low", "managementReviewId",
    "managementReviewTitle", "manualEvidenceId", "materialKind", "materialUrl", "measurementMethod",
    "measures", "measuresTaken", "mechanism", "medium", "memberId", "memberRole", "message",
    "method", "mlDsaFingerprint", "model", "name", "nameHint", "names", "ndaAcceptedAt", "ndaText",
    "necessityAndProportionality", "need", "nextAfter", "nextBefore", "nextCursor",
    "nextHistoryBefore", "nextRenewalOn", "nextReview", "nextReviewDueOn", "nextReviewOn", "nextTaskId",
    "nonconformityId", "nonconformityIds", "nonconformityTitle", "notApplicableReason",
    "notMeasuredReason", "note", "notes", "notificationDeadlineAt", "objective", "obligationKind", "observationId",
    "observedAt", "observedCheckId", "observedFrom", "occurredAt", "ocsfSchemaVersion",
    "oktaRosterDecision", "oktaRosterExpiresOn", "oktaRosterReason", "openRemediationDueOn",
    "openedAt", "options", "organisationRole", "origin", "originalDigest", "osVersion", "outcome",
    "overlappingSettings", "oversight", "ownerMemberId", "ownerRole", "packId", "packageDigest", "parentId",
    "partialReasons", "partialRunReason", "passesWhen", "pausedOn", "performedAt",
    "performedByMemberId", "periodFrom", "periodId", "periodState", "periodUntil", "permissions",
    "personId", "personalDataCategories", "phasedUpdateRefs", "pinId", "pinnedAt",
    "pinnedCheckResult", "placedAt", "placeholders", "plannedAt", "plannedDate", "platform",
    "policyId", "policyRosterId", "policyTitle", "populationDigest", "populationId", "postedAt",
    "preparedAt", "presets", "previousDueOn", "previousEndsOn", "previousHolderMemberId",
    "previousInScopeFrom", "previousMemberId", "previousRole", "previousStartsOn", "previousTaskId",
    "primaryAction", "privacyUrl", "privateEvidence", "processingRole",
    "processorControllerInformedAt", "productName", "prompt", "proofCheckId", "proofCheckedAt",
    "proofEvidenceRevisionDigest", "proofRunId", "proposalWaitsFor", "proposedAt",
    "proposedByMemberId", "provider", "providerId", "providingRole", "prowlerCheckId",
    "prowlerEvidenceId", "publicSummary", "publicTitle", "publicUrl", "publishedAt",
    "publishedByMemberId", "publisher", "purpose", "question", "queueState", "ratedAt",
    "ratingMatrixNote", "rationale", "rawStatusCode", "reach", "readAt", "readiness",
    "readinessState", "reason", "reasonCode", "reasons", "reassignedAt", "reassignedFromMemberId",
    "receivedOn", "recipientId", "recipientMemberId", "recipients", "recordId", "recordKind",
    "recordTitle", "recordedAt", "recordedByMemberId", "recordedDecision", "recorded_at",
    "redactedContentType", "redactedDigest", "redactedFields", "redactedFileName", "reference",
    "referenceCode", "references", "refusalLegalBasis", "refusalReason", "region", "rejectedAt",
    "rejectionReason", "releaseReason", "releasedAt", "remediationId", "remediationOwnerMemberId",
    "remediationTaskId", "removalRecordedAt", "removalReference", "removedAt", "removedOn",
    "renewalDueOn", "renewalOn", "renewsExceptionId", "reopenReason", "repeat", "replyToId",
    "reportFileId", "reportId", "reportedAt", "reportedCoverage", "reportedOutcome",
    "reportedVerdict", "reporterMemberId", "repository", "repositoryId", "requestId",
    "requestTypes", "requestedAt", "requestedByMemberId", "requestedByRole", "requesterMemberId",
    "requesterRef", "requesterType", "requiredWhen", "requirement", "requirementRefs",
    "requirements", "residual", "residualImpact", "residualLikelihood", "residualRisk",
    "resolutionNote", "resolvedAt", "resolvedByMemberId", "resourceId", "resourceScope",
    "resourceType", "respondedOn", "response", "responseEvidenceRef", "restoreVerificationOutput",
    "restoredSummary", "restrictedExportClasses", "result", "resumedOn", "retentionDueAt",
    "retentionPeriod", "retiredAt", "retiredByMemberId", "retiredOn", "retirementReason",
    "reviewCadenceNote", "reviewDate", "reviewDueOn", "reviewId", "reviewInterval",
    "reviewMustExamineOneOf", "reviewNote", "reviewOn", "reviewState", "reviewedAt",
    "reviewedByMemberId", "reviewedOn", "reviewedOwnerMemberId", "reviewerMemberId", "revisedAt",
    "revisedByMemberId", "revisionDigest", "revisionsNextBefore", "revokedAt", "revokedByMemberId",
    "riskCategory", "riskId", "riskImpactNote", "riskLifecycleReason", "riskReason", "riskSnapshotTitle",
    "riskStatement", "riskTitle", "riskToIndividuals", "riskTreatmentItemTitle", "risks", "role",
    "roleId", "roleTitle", "rollbackPlan", "rootCause", "rosterDigest", "rosterId", "roundId",
    "rule", "ruleId", "ruleTitle", "ruleVersion", "runReason", "safeguardId", "safeguards",
    "sampledAt", "scanId", "scannerName", "scannerVersion", "scenario", "scope", "scopeEntryId",
    "scopeEntryIds", "scopeEntryName", "scopeFirstDayReason", "screenedAt", "screenedByMemberId",
    "screeningId", "section", "sectionOutline", "securityPageUrl", "seed", "seen_at", "selectedAt",
    "selectedByMemberId", "selectedEngagementIds", "sentAt", "serialNumber", "service",
    "serviceGrant", "setAt", "severity", "severityScale", "shippedPrimaryStarterControl",
    "signInMethod", "signedAt", "signedOffAt", "signedOn", "signingFingerprint", "since",
    "site_key", "slug", "snapshotId", "soaVersionId", "source", "sourceAnswerId",
    "sourceBackupDigest", "sourceCoverage", "sourceDigest", "sourceEdition", "sourceGroupId",
    "sourceGroupName", "sourceHash", "sourceId", "sourceKind", "sourceLabel", "sourceName", "sourceNote",
    "sourcePolicyId", "sourceProvider", "sourceReference", "sourceTitle", "sourceUrl", "standing", "start",
    "startedAt", "starterControlId", "starterControlTitle", "starterControls", "startsOn", "state",
    "stateChangedAt", "statementId", "statementTitle", "status", "strategy", "subject",
    "submittedAt", "submittedByMemberId", "subprocessorsUrl", "summary", "supersededByScanId",
    "supersededOn", "suppressionNote", "syncRecord", "systemId", "systemKind", "systemName",
    "systemScopeEntryId", "targetEnd", "targetId", "targetKind", "targetName", "targetOn",
    "targetRef", "targetStart", "testRuleId", "testSetting", "testSettingLabel", "testTitle",
    "testerMemberId", "testingGuardrails", "testingNote", "text", "thirdCountryTransfers", "thread",
    "threat", "threatKey", "tier", "tierAssessedOn", "timelineNextBefore", "timeliness", "title",
    "toDueOn", "toState", "today", "tokenName", "tombstonedAt", "transferSafeguard",
    "transientSignIn", "treatment", "trigger", "trustPageUrl", "turnState", "type", "unsetSettings",
    "until", "updatedAt", "updatedByMemberId", "uploadedAt", "uploadedByMemberId",
    "uploadedThrough", "url", "validUntil", "value", "vendorId", "vendorIds", "vendorName",
    "verdict", "verificationName", "verificationValue", "verifiedAt", "verifiedByMemberId",
    "version", "vulnerability", "vulnerabilityId", "vulnerabilityTitle", "waitingSince", "website",
    "windowFrom", "windowUntil", "withdrawnAt", "withdrawnByMemberId", "withdrawnReason",
    "withheldReason", "workspaceId", "workspaceName",
];

// Includes fields handled by stricter projections and participants, which
// are replaced with a count. Classify exact names so new keys need review.
#[rustfmt::skip]
const PERSONAL: &[&str] = &[
    "account", "affectedPeople", "auditorAffiliation", "auditorName", "authorDisplayName", "autoApprovedDomain",
    "codeExpiresAt", "contactDetails", "contactEmail", "createdByDisplayName", "department",
    "displayName", "dpoContact", "email", "entraAdministrator", "fullName", "googleAdministrator",
    "identifyingNotes", "invitedByDisplayName", "lastSignedInAt", "login", "managerName",
    "ndaAcceptedName", "ndaExempt", "ndaExemptMatch", "oktaAdministrator", "organisation", "owedTo",
    "participants", "personDisplayName", "personEmail", "personName", "phone",
    "removedByDisplayName", "representativeContact", "requester", "requesterEmail", "requesterName",
    "revokedByDisplayName", "sampleLabel", "screening", "screeningCompletedOn", "userPrincipalName",
    "visitor", "withdrawnByName",
];

// These objects have dynamic keys. Their string values are classified by
// the map property, not by a user-defined key or a record ID.
#[rustfmt::skip]
const STRING_MAPS: &[&str] = &[
    "followUpStates", "tierAnswers", "tiers",
];

pub(super) fn is_string_map(key: &str) -> bool {
    STRING_MAPS.contains(&key)
}

pub(super) fn policy(key: &str) -> Option<Policy> {
    // The frame allow-list and the one-time backend secret are never tool output.
    if matches!(key, "origins" | "secret") || PERSONAL.binary_search(&key).is_ok() {
        Some(Policy::Withhold)
    } else if NON_PERSONAL.binary_search(&key).is_ok() || is_string_map(key) {
        Some(Policy::Keep)
    } else {
        None
    }
}
