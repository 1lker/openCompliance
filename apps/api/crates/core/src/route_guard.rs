//! Who may call each API route. A route states its requirement where it is registered, through
//! [`ApiRoutes`] and the method builders below; `enforce` applies it before the handler runs, and
//! `access::guard` applies it again inside the handler's transaction. The registered list is what
//! the route matrix test walks. A token route requires an API token's scope instead of a member;
//! `api_tokens` applies it the same way. `route_guard_app::app` is the only place the
//! application's router is built.

pub mod automation;
pub mod record_writes;

/// Only static, installation-independent API responses may opt into public caching.
#[derive(Clone)]
pub struct StaticPublicDocument;

use std::{future::Future, path::Path, pin::Pin, sync::Arc};

use axum::{
    Extension, Router,
    extract::Request,
    handler::Handler,
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{self, MethodRouter},
};
use tower_http::{
    compression::{
        CompressionLayer,
        predicate::{DefaultPredicate, NotForContentType, Predicate},
    },
    services::{ServeDir, ServeFile},
};

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    api_tokens::{self, Scope},
    capabilities::{self, Capability, PRESETS, Reach},
    config::DueSoonWindow,
    trust_center_site::{
        PageRenderer, PageRequest, Source, Surface, TrustCenterSite, app_page_without_slash,
        is_public_page, requested_host,
    },
};

/// Responses sent as they are: downloads that are compressed already (archives, PDFs) and raw bytes,
/// which compressing again would only slow down.
const SENT_AS_STORED: [&str; 4] = [
    "application/zip",
    "application/pdf",
    "application/octet-stream",
    "application/vnd.openxmlformats-officedocument.",
];

/// The status a signed-in member gets on every route their role may not call.
pub const WRONG_ROLE: StatusCode = StatusCode::FORBIDDEN;

pub fn wrong_role_error() -> AppError {
    AppError::new(WRONG_ROLE, ErrorCode::RoleNotAllowed)
}

/// What a route requires of an internal member. Every route that admits members names one;
/// the presets that satisfy it come only from the permission matrix in `capabilities`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Internal {
    /// No internal member: the route serves external roles only.
    Nobody,
    /// Every internal member, whatever their presets: their own work list.
    Anyone,
    /// An internal member with the Administrator preset itself, whatever a custom role adds up to.
    Administrators,
    /// An internal member whose presets grant the capability at least this far.
    Holding(Capability, Reach),
    /// An internal member whose presets grant any of these capabilities at least this far.
    HoldingAny(&'static [(Capability, Reach)]),
    /// An internal member whose presets grant every one of these capabilities at least this far.
    HoldingAll(&'static [(Capability, Reach)]),
}

/// Who a route admits: internal members by capability, external members by role.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Admits {
    pub internal: Internal,
    /// External roles only; an internal member is admitted by `internal`, never by role.
    pub external: &'static [Role],
}

impl Admits {
    pub const fn holding(capability: Capability, reach: Reach) -> Self {
        Self {
            internal: Internal::Holding(capability, reach),
            external: &[],
        }
    }

    pub const fn external(roles: &'static [Role]) -> Self {
        Self {
            internal: Internal::Nobody,
            external: roles,
        }
    }

    /// The same, also admitting these external roles.
    pub const fn or(self, external: &'static [Role]) -> Self {
        Self {
            internal: self.internal,
            external,
        }
    }

    pub fn admits(&self, member: &Member) -> bool {
        if member.role != Role::Operator {
            return self.external.contains(&member.role);
        }
        match self.internal {
            Internal::Nobody => false,
            Internal::Anyone => true,
            Internal::Administrators => member.has_administrator_preset(),
            Internal::Holding(capability, reach) => {
                member.reach(capability).is_some_and(|held| held >= reach)
            }
            Internal::HoldingAny(grants) => grants.iter().any(|(capability, reach)| {
                member.reach(*capability).is_some_and(|held| held >= *reach)
            }),
            Internal::HoldingAll(grants) => {
                !grants.is_empty()
                    && grants.iter().all(|(capability, reach)| {
                        member.reach(*capability).is_some_and(|held| held >= *reach)
                    })
            }
        }
    }

    /// Admits nobody at all: a declaration no test lets through.
    pub fn is_empty(&self) -> bool {
        matches!(
            self.internal,
            Internal::Nobody | Internal::HoldingAny(&[]) | Internal::HoldingAll(&[])
        ) && self.external.is_empty()
    }

    /// SQL predicate: the member at `member` of workspace `workspace` (both SQL expressions) is one
    /// this admits. False for a member who left.
    pub fn holder_sql(&self, workspace: &str, member: &str) -> String {
        format!(
            "EXISTS (SELECT 1 FROM workspace_members holder
                     WHERE (holder.workspace_id, holder.member_id) = ({workspace}, {member})
                       AND {})",
            self.member_sql("holder")
        )
    }

    /// SQL predicate: the `workspace_members` row `alias` is a member this admits, by the same
    /// matrix as [`Admits::admits`], for a query that asks who may hold or answer a record.
    pub fn member_sql(&self, alias: &str) -> String {
        self.member_sql_with_grants(
            alias,
            &format!("custom_role_grants({alias}.workspace_id, {alias}.custom_role_id)"),
        )
    }

    /// The same for a row `alias` that keeps a `role` and `presets` as they once were, with the SQL
    /// expression `grants` for what its custom role granted then.
    pub fn member_sql_with_grants(&self, alias: &str, grants: &str) -> String {
        let mut alternatives = Vec::new();
        // Derive the acceptable custom cells from the same matrix as the preset list.
        let holds = |capability: Capability, reach: Reach| {
            let mut cells = Vec::new();
            let mut presets = Vec::new();
            for preset in PRESETS {
                for grant in capabilities::grants(preset) {
                    if grant.capability == capability && grant.reach >= reach {
                        presets.push(format!("'{}'", snake(&format!("{preset:?}"))));
                        let cell = serde_json::to_string(&[grant]).expect("static permission cell");
                        if !cells.contains(&cell) {
                            cells.push(cell);
                        }
                    }
                }
            }
            if presets.is_empty() {
                return "FALSE".to_owned();
            }
            let mut clauses = vec![format!(
                "{alias}.presets && ARRAY[{}]::member_preset[]",
                presets.join(",")
            )];
            for cell in cells {
                clauses.push(format!("COALESCE({grants} @> '{cell}'::jsonb, FALSE)"));
            }
            format!("({})", clauses.join(" OR "))
        };
        let condition = match self.internal {
            Internal::Nobody | Internal::HoldingAny(&[]) | Internal::HoldingAll(&[]) => None,
            Internal::Anyone => Some("TRUE".to_owned()),
            Internal::Administrators => Some(format!(
                "'administrator'::member_preset = ANY({alias}.presets)"
            )),
            Internal::Holding(capability, reach) => Some(holds(capability, reach)),
            Internal::HoldingAny(grants) | Internal::HoldingAll(grants) => {
                let join = if matches!(self.internal, Internal::HoldingAll(_)) {
                    " AND "
                } else {
                    " OR "
                };
                Some(
                    grants
                        .iter()
                        .map(|&(c, r)| holds(c, r))
                        .collect::<Vec<_>>()
                        .join(join),
                )
            }
        };
        if let Some(condition) = condition {
            alternatives.push(format!("({alias}.role='operator' AND ({condition}))"));
        }
        if !self.external.is_empty() {
            alternatives.push(format!(
                "{alias}.role IN ({})",
                self.external
                    .iter()
                    .map(|role| format!("'{}'", format!("{role:?}").to_lowercase()))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if alternatives.is_empty() {
            "FALSE".to_owned()
        } else {
            format!("({})", alternatives.join(" OR "))
        }
    }
}

/// Workspace administration: members, connectors and deployment settings.
pub const ADMINISTER: Admits =
    Admits::holding(Capability::WorkspaceAdministration, Reach::Workspace);
/// Settings that decide how members sign in and how their accounts are kept: the Administrator
/// preset itself, as [`Member::may_manage`] asks for its holders.
pub const MANAGE_SIGN_IN: Admits = Admits {
    internal: Internal::Administrators,
    external: &[],
};
/// Program management: frameworks, scope, controls, risks, policies, vendors and engagements.
pub const MANAGE_PROGRAM: Admits = Admits::holding(Capability::ProgramManagement, Reach::Workspace);
/// Approval: publishing policies, approving vendors and deciding check exceptions.
pub const APPROVE: Admits = Admits::holding(Capability::Approval, Reach::Workspace);
/// An approver who also manages the program: leaving a resource of the asset inventory, which program
/// management reads, out of the tests.
pub const APPROVE_AND_MANAGE_PROGRAM: Admits = Admits {
    internal: Internal::HoldingAll(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[],
};
/// Reads of the policy library: program management and approval (read-only access to policies an
/// approver reviews and publishes).
pub const READ_POLICIES: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[],
};
/// Reads of the vendor register: program management, approval (read-only access to vendors an
/// approver approves), and external reviewers (vendors selected in their open audit engagements).
pub const READ_VENDORS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[Role::Reviewer],
};
/// Internal members who can open a vendor. Anyone on the team may own one; an owner outside this is marked.
pub const OPENS_VENDORS: Admits = Admits {
    internal: READ_VENDORS.internal,
    external: &[],
};
/// Internal members who can open every vulnerability. Anyone on the team may own one; an owner outside this
/// is marked, unless they approve and it has an acceptance proposal. Scanners give new ones to these members.
pub const OPENS_VULNERABILITIES: Admits = MANAGE_PROGRAM;
/// Internal members who can open an incident. Anyone on the team may own one; an owner outside this is marked.
pub const OPENS_INCIDENTS: Admits = MANAGE_PROGRAM;
/// Reads of the change register: program management, approval (narrowed to changes that wait for a
/// decision or carry one), participants (their own requests) and external reviewers (changes
/// sampled in their open audit engagements).
pub const READ_CHANGES: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[Role::Participant, Role::Reviewer],
};
/// Reads of the vulnerability register: program management, approval (narrowed to vulnerabilities
/// with an acceptance proposal) and external reviewers (vulnerabilities selected in their open
/// audit engagements).
pub const READ_VULNERABILITIES: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[Role::Reviewer],
};
/// Reads of what an approval signs as a whole: the ISO 27001 Statement of Applicability versions
/// and the ISMS registers. Program management keeps them; an approver reads all of what they
/// sign and changes none of it.
pub const READ_ISMS_APPROVALS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[],
};
/// Reads of checks and their exceptions: contribution reaching at least assigned work (narrowed to
/// checks named by an assignee's open remediation tasks), and approval (narrowed to checks with an
/// exception proposal). Compose with `.or(&[Role::Reviewer, ...])` for external roles.
pub const READ_CHECKS_OR_APPROVE: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::Contribution, Reach::AssignedWork),
        (Capability::Approval, Reach::Workspace),
    ]),
    external: &[],
};
/// Test settings: the parameters each test judges with.
pub const SET_TEST_SETTINGS: Admits = Admits::holding(Capability::TestSettings, Reach::Workspace);
/// Privacy: reading restricted identifying requester details and managing data subject requests.
pub const PRIVACY: Admits = Admits::holding(Capability::Privacy, Reach::Workspace);
/// Legal hold: placing and releasing legal holds overriding evidence retention rules.
pub const LEGAL_HOLD: Admits = Admits::holding(Capability::LegalHold, Reach::Workspace);
/// Reads of evidence retention rules, previews, record statuses, legal holds, and tombstones.
pub const READ_RETENTION: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::Privacy, Reach::Workspace),
        (Capability::LegalHold, Reach::Workspace),
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::WorkspaceAdministration, Reach::Workspace),
    ]),
    external: &[],
};
/// Reads of the data subject requests register: privacy holders read full records; other admitted
/// internal operators read counts, status and pseudonymous references; external reviewers read
/// only selected, pseudonymised rows in their open audit engagements.
pub const READ_DATA_SUBJECT_REQUESTS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::Privacy, Reach::Workspace),
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::Contribution, Reach::OwnControls),
    ]),
    external: &[Role::Reviewer],
};
/// Contribution that reads every control and changes the member's own.
pub const OWN_CONTROLS: Admits = Admits::holding(Capability::Contribution, Reach::OwnControls);
/// Contribution to the work assigned to the member.
pub const ASSIGNED_WORK: Admits = Admits::holding(Capability::Contribution, Reach::AssignedWork);
/// Reads that workspace administration and program management both need: the GitHub schedule and
/// coverage, and Connector coverage. Administration sets up and changes the connectors; program
/// management follows up what they test.
pub const ADMINISTER_OR_MANAGE_PROGRAM: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::ProgramManagement, Reach::Workspace),
    ]),
    external: &[],
};
/// Reads of the test catalogue and each test's page: contribution that reads every control, test
/// settings, whose holders change a test's settings on its page, and external reviewers.
pub const READ_TESTS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::Contribution, Reach::OwnControls),
        (Capability::TestSettings, Reach::Workspace),
    ]),
    external: &[Role::Reviewer],
};
/// An administrator whose contribution reaches at least their own controls: choosing controls for
/// an upload token, which never grants more than its creator can upload in the browser.
pub const ADMINISTER_AND_OWN_CONTROLS: Admits = Admits {
    internal: Internal::HoldingAll(&[
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::Contribution, Reach::OwnControls),
    ]),
    external: &[],
};
/// Program management whose contribution reads every control: taking a framework's evidence away as
/// files. Program management alone opens the framework, but not the files and results on its controls.
pub const MANAGE_PROGRAM_AND_OWN_CONTROLS: Admits = Admits {
    internal: Internal::HoldingAll(&[
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Contribution, Reach::OwnControls),
    ]),
    external: &[],
};
/// An administrator whose contribution reaches at least their assigned work: choosing evidence
/// requests for an upload token, which never grants more than its creator can upload in the
/// browser.
pub const ADMINISTER_AND_ASSIGNED_WORK: Admits = Admits {
    internal: Internal::HoldingAll(&[
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::Contribution, Reach::AssignedWork),
    ]),
    external: &[],
};
/// Reads of full Prowler scan imports, findings, verification receipts, and original reports:
/// workspace administration, program management, and contribution that reads every control.
/// External reviewers are never admitted.
pub const READ_PROWLER_IMPORTS: Admits = Admits {
    internal: Internal::HoldingAny(&[
        (Capability::WorkspaceAdministration, Reach::Workspace),
        (Capability::ProgramManagement, Reach::Workspace),
        (Capability::Contribution, Reach::OwnControls),
    ]),
    external: &[],
};
/// Any internal member of the workspace, regardless of preset; the handler enforces record
/// ownership (such as a risk owner accepting residual risk on a risk they own).
pub const ANY_INTERNAL_MEMBER: Admits = Admits {
    internal: Internal::Anyone,
    external: &[],
};
/// Every member, each reading only their own.
pub const ANY_MEMBER: Admits = Admits {
    internal: Internal::Anyone,
    external: &[Role::Reviewer, Role::Tester, Role::Participant],
};
/// Who may write comments at all: every internal member, and participants (who read the evidence
/// requests assigned to them). Each record is then checked by `record_comments::readable_by`.
/// Only members who may comment can delegate changes through MCP. Each tool
/// also requires the capability of its own route.
pub const COMMENTERS: Admits = Admits {
    internal: Internal::Anyone,
    external: &[Role::Participant],
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Requirement {
    /// Serves callers without a session. The text says why the route needs none.
    Public(&'static str),
    /// A signed-in member of a private workspace whom `Admits` admits.
    Members(Admits),
    /// The member must have signed in directly. Delegation cannot mint further access.
    DirectMembers(Admits),
    /// `Members`, and in public demo mode anyone, who reads the demo workspace.
    MembersOrPublicDemo(Admits),
    /// `Members`, where the handler records a refused member's attempt before refusing it with
    /// [`WRONG_ROLE`]; it reads the outcome from `access::guard_recording_refusal`.
    MembersRecordingRefusals(Admits),
    /// An API token of a private workspace that holds this scope. No session is read: a session
    /// cookie does not reach a token route, and a token does not reach any other route.
    Token(Scope),
    Platform(&'static str),
}

impl Requirement {
    /// Who the route admits, or `None` for a route that admits no member: a public route, or a
    /// token route.
    pub fn admits(self) -> Option<Admits> {
        match self {
            Self::Public(_) | Self::Token(_) | Self::Platform(_) => None,
            Self::Members(admits)
            | Self::DirectMembers(admits)
            | Self::MembersOrPublicDemo(admits)
            | Self::MembersRecordingRefusals(admits) => Some(admits),
        }
    }

    /// The same session requirements apply before dispatch and inside the transaction.
    pub fn admission(self, method: &Method) -> Option<Admission> {
        Some(Admission {
            admits: self.admits()?,
            direct_only: matches!(self, Self::DirectMembers(_)),
            write: writes(method),
            record_refusal: matches!(self, Self::MembersRecordingRefusals(_)),
        })
    }

    /// What the contract publishes as the route's required capability.
    pub fn capability_label(self) -> String {
        if let Self::Platform(_) = self {
            return "platform_key".to_owned();
        }
        if let Self::Token(scope) = self {
            return format!("api_token:{}", scope.as_str());
        }
        let Some(admits) = self.admits() else {
            return "public".to_owned();
        };
        let internal = match admits.internal {
            Internal::Nobody => None,
            Internal::Anyone => Some("any_internal_member".to_owned()),
            Internal::Administrators => Some("administrator_preset".to_owned()),
            Internal::Holding(capability, reach) => Some(grant_label(capability, reach)),
            Internal::HoldingAny(grants) => Some(
                grants
                    .iter()
                    .map(|(capability, reach)| grant_label(*capability, *reach))
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            Internal::HoldingAll(grants) => (!grants.is_empty()).then(|| {
                grants
                    .iter()
                    .map(|(capability, reach)| grant_label(*capability, *reach))
                    .collect::<Vec<_>>()
                    .join(" & ")
            }),
        };
        internal
            .into_iter()
            .chain(
                admits
                    .external
                    .iter()
                    .map(|role| format!("{role:?}").to_lowercase()),
            )
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

fn grant_label(capability: Capability, reach: Reach) -> String {
    format!(
        "{}:{}",
        snake(&format!("{capability:?}")),
        snake(&format!("{reach:?}"))
    )
}

fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (index, character) in name.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

/// The requirement of the route being served, for the guard inside the handler.
#[derive(Clone, Copy)]
pub struct Admission {
    pub admits: Admits,
    pub direct_only: bool,
    /// The method changes state: the guard holds the sign-in policy row in the transaction.
    pub write: bool,
    pub record_refusal: bool,
}

tokio::task_local! {
    pub static ADMISSION: Admission;
}

/// The admission of the route being served; `None` outside a declared route.
pub(crate) fn admission() -> Option<Admission> {
    ADMISSION.try_with(|admission| *admission).ok()
}

pub fn writes(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

/// The refusal of a change in the public example (`AccessPolicy::read_only`).
pub fn example_read_only_error() -> AppError {
    AppError::new(StatusCode::FORBIDDEN, ErrorCode::ExampleReadOnly)
}

/// The only changes the public example accepts: switching to another example role, signing out
/// and keeping the visitor's own session open while they use it. Paths are matched with and
/// without the `/api` prefix the router nests them under.
fn read_only_exempt(method: &Method, path: &str) -> bool {
    let path = path.strip_prefix("/api").unwrap_or(path);
    matches!(
        (method, path),
        (&Method::POST, "/example/session" | "/session/activity") | (&Method::DELETE, "/session")
    )
}

/// Whether the public example refuses this request: it changes state and is not exempt.
fn refused_as_read_only(request: &Request) -> bool {
    writes(request.method())
        && request
            .extensions()
            .get::<AppState>()
            .is_some_and(|state| state.access.read_only)
        && !read_only_exempt(request.method(), request.uri().path())
}

fn refused_response(failure: AppError) -> Response {
    let refusal = Refusal {
        status: failure.status(),
        error: failure.code().as_str(),
    };
    let mut response = failure.into_response();
    response.extensions_mut().insert(refusal);
    response
}

async fn enforce(
    requirement: Requirement,
    require_active_collection: bool,
    request: Request,
    next: Next,
) -> Response {
    crate::connection_wait::budgeted(guarded(
        requirement,
        require_active_collection,
        request,
        next,
    ))
    .await
}

async fn guarded(
    requirement: Requirement,
    require_active_collection: bool,
    mut request: Request,
    next: Next,
) -> Response {
    if refused_as_read_only(&request) {
        return refused_response(example_read_only_error());
    }
    if let Requirement::Platform(operation) = requirement {
        return crate::platform::enforce(operation, request, next).await;
    }
    if let Requirement::Token(scope) = requirement {
        return enforce_token(scope, request, next).await;
    }
    let Some(admission) = requirement.admission(request.method()) else {
        return next.run(request).await;
    };
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        tracing::error!("A guarded route was served without the application state");
        return AppError::internal(ErrorCode::AccessUnavailable).into_response();
    };
    if matches!(requirement, Requirement::MembersOrPublicDemo(_)) && state.access.public_demo {
        return next.run(request).await;
    }
    let server_window = request.extensions().get::<DueSoonWindow>().copied();
    match access::admit(&state, request.headers(), admission, server_window).await {
        Ok(window) => {
            match window {
                Some(window) => {
                    request.extensions_mut().insert(window);
                }
                None => {
                    request.extensions_mut().remove::<DueSoonWindow>();
                }
            }
            if require_active_collection {
                match crate::installation_identity::is_paused(&state.pool).await {
                    Ok(true) => {
                        return refused_response(
                            crate::installation_identity::collection_paused_failure(),
                        );
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::error!(
                            ?error,
                            "Could not read installation collection pause state"
                        );
                        return refused_response(crate::errors::database_unavailable(error));
                    }
                }
            }
            ADMISSION.scope(admission, next.run(request)).await
        }
        Err(failure) => refused_response(failure),
    }
}

/// The guard of a token route: the token's checks in `api_tokens::admit`, under the deployment's
/// token settings, or their interim values on a router built without them.
async fn enforce_token(scope: Scope, request: Request, next: Next) -> Response {
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        tracing::error!("A token route was served without the application state");
        return AppError::internal(ErrorCode::AccessUnavailable).into_response();
    };
    let settings = request
        .extensions()
        .get::<api_tokens::Settings>()
        .copied()
        .unwrap_or_default();
    let admission = api_tokens::Admission {
        scope,
        write: writes(request.method()),
    };
    let mut budget = None;
    let mut response =
        match api_tokens::admit(&state, request.headers(), scope, settings, &mut budget).await {
            Ok(token) => {
                let answer = api_tokens::ADMISSION
                    .scope(admission, next.run(request))
                    .await;
                // The guard records authentication and scope refusals. Record failed
                // input and business-rule checks too, without logging request data.
                if token.service_account_id.is_some()
                    && answer.status().is_client_error()
                    && !matches!(
                        answer.status(),
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                    )
                {
                    let recorded = async {
                        let mut conn = crate::connection_wait::acquire(&state.pool).await?;
                        api_tokens::event(&mut conn, &token, "service_request_refused").await
                    }
                    .await;
                    if recorded.is_err() {
                        tracing::error!("Could not record a refused service account request");
                    }
                }
                answer
            }
            Err(refusal) => refusal.into_response(),
        };
    if let Some(budget) = budget {
        budget.headers(response.headers_mut());
    }
    response
}

/// Why the guard refused a request: the status and error code of its answer. It rides on the
/// guard's own response, so a route that answers a browser can tell the guard's refusals from
/// its handler's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub error: &'static str,
}

/// What a person can do about a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// There is no current session: sign in again.
    SessionEnded,
    /// The signed-in role may not call the route: ask an operator.
    RoleNotAllowed,
    /// The request did not come from this application's own pages: start again from the screen.
    OriginNotAllowed,
    /// The guard could not decide, or the route is not served here.
    Unavailable,
}

impl Refusal {
    pub fn cause(self) -> Cause {
        match (self.status, self.error) {
            (StatusCode::UNAUTHORIZED, _) => Cause::SessionEnded,
            (WRONG_ROLE, "role_not_allowed") => Cause::RoleNotAllowed,
            (StatusCode::FORBIDDEN, "origin_not_allowed") => Cause::OriginNotAllowed,
            _ => Cause::Unavailable,
        }
    }
}

/// How a route answers the guard's refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalAnswer {
    /// The status and a JSON body, as every API route does.
    Json,
    /// A redirect to the screen the browser came from, for a route a browser submits as a page.
    Page,
}

/// One registered method of a route and what it requires.
#[derive(Clone, Debug)]
pub struct Declared {
    pub method: Method,
    pub path: String,
    pub handler: &'static str,
    pub requirement: Requirement,
    pub refusal_answer: RefusalAnswer,
    pub require_active_collection: bool,
}

/// The methods of one path, each with its requirement.
pub struct Endpoint {
    router: MethodRouter<AppState>,
    methods: Vec<(Method, Requirement, bool, &'static str)>,
    refusal_answer: RefusalAnswer,
}

type AnswerFuture = Pin<Box<dyn Future<Output = Response> + Send>>;

/// A handler whose own type is forgotten. axum wraps a handler in several service types, and with
/// about 900 handlers the compiler spent a third of the largest feature crate's build time proving
/// the same bounds for every wrapper of every handler. With one type it does so once.
#[derive(Clone)]
struct AnyHandler(Arc<dyn Fn(Request, AppState) -> AnswerFuture + Send + Sync>);

impl AnyHandler {
    fn new<H, T>(handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        Self(Arc::new(move |request, state| {
            Box::pin(handler.clone().call(request, state))
        }))
    }
}

impl Handler<(), AppState> for AnyHandler {
    type Future = AnswerFuture;

    fn call(self, request: Request, state: AppState) -> Self::Future {
        (self.0)(request, state)
    }
}

/// Puts the guard in front of `router`. Not generic, so the guard's closure is one type for every
/// handler and the compiler generates the layer's code once instead of once per handler.
fn behind_guard(
    router: MethodRouter<AppState>,
    requirement: Requirement,
    require_active_collection: bool,
) -> MethodRouter<AppState> {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        enforce(requirement, require_active_collection, request, next)
    }))
}

fn method<H, T>(
    method: Method,
    requirement: Requirement,
    require_active_collection: bool,
    handler: H,
) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    // Apply the direct-session floor even to administrator writes registered by
    // other feature crates. Dispatch and the declared route matrix must agree.
    let requirement = match requirement {
        Requirement::Members(admits)
            if writes(&method) && [ADMINISTER, MANAGE_SIGN_IN].contains(&admits) =>
        {
            Requirement::DirectMembers(admits)
        }
        requirement => requirement,
    };
    let filter = routing::MethodFilter::try_from(method.clone())
        .expect("Guarded routes use standard methods");
    let handler_name = std::any::type_name::<H>();
    Endpoint {
        router: behind_guard(
            routing::on(filter, AnyHandler::new(handler)),
            requirement,
            require_active_collection,
        ),
        methods: vec![(method, requirement, require_active_collection, handler_name)],
        refusal_answer: RefusalAnswer::Json,
    }
}

pub fn get<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::GET, requirement, false, handler)
}

pub fn post<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::POST, requirement, false, handler)
}

/// A POST route that reaches an external provider and must refuse with `409 collection_paused`
/// while a restored or drill installation has collection paused. Checked after session/role guard.
pub fn post_collecting<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::POST, requirement, true, handler)
}

pub fn put<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::PUT, requirement, false, handler)
}

/// A PUT route that reaches an external provider and must refuse with `409 collection_paused`
/// while a restored or drill installation has collection paused. Checked after session/role guard.
pub fn put_collecting<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::PUT, requirement, true, handler)
}

pub fn patch<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::PATCH, requirement, false, handler)
}

pub fn delete<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::DELETE, requirement, false, handler)
}

impl Endpoint {
    fn and(mut self, other: Endpoint) -> Self {
        self.router = self.router.merge(other.router);
        self.methods.extend(other.methods);
        self
    }

    pub fn post<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(post(requirement, handler))
    }

    pub fn post_collecting<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(post_collecting(requirement, handler))
    }

    pub fn put<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(put(requirement, handler))
    }

    pub fn put_collecting<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(put_collecting(requirement, handler))
    }

    pub fn patch<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(patch(requirement, handler))
    }

    pub fn delete<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(delete(requirement, handler))
    }

    /// Answers the guard's refusals of this path with `present` instead of the JSON body, for a
    /// route that a browser submits as a page. Who is refused does not change, and a refusal the
    /// handler gives itself is left as the handler made it.
    pub fn presenting_refusals(mut self, present: fn(Refusal) -> Response) -> Self {
        self.refusal_answer = RefusalAnswer::Page;
        self.router = self.router.layer(middleware::from_fn(
            move |request: Request, next: Next| async move {
                let response = next.run(request).await;
                match response.extensions().get::<Refusal>() {
                    Some(refusal) => present(*refusal),
                    None => response,
                }
            },
        ));
        self
    }

    /// Applies a layer, such as a body limit, to every method of the path. It runs before the
    /// requirement is checked.
    pub fn layer<L>(mut self, layer: L) -> Self
    where
        L: tower::Layer<axum::routing::Route> + Clone + Send + Sync + 'static,
        L::Service: tower::Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as tower::Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as tower::Service<Request>>::Error: Into<std::convert::Infallible> + 'static,
        <L::Service as tower::Service<Request>>::Future: Send + 'static,
    {
        self.router = self.router.layer(layer);
        self
    }
}

/// The API router, built only from declared routes.
pub struct ApiRoutes {
    router: Router<AppState>,
    declared: Vec<Declared>,
}

impl Default for ApiRoutes {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiRoutes {
    pub fn new() -> Self {
        Self {
            router: Router::new(),
            declared: Vec::new(),
        }
    }

    pub fn route(mut self, path: &str, endpoint: Endpoint) -> Self {
        let refusal_answer = endpoint.refusal_answer;
        self.declared.extend(endpoint.methods.into_iter().map(
            |(method, requirement, require_active_collection, handler)| Declared {
                method,
                path: path.to_owned(),
                handler,
                requirement,
                refusal_answer,
                require_active_collection,
            },
        ));
        self.router = self.router.route(path, endpoint.router);
        self
    }

    pub fn merge(mut self, other: ApiRoutes) -> Self {
        self.declared.extend(other.declared);
        self.router = self.router.merge(other.router);
        self
    }

    /// Install a dependency on the API itself so internal dispatch and HTTP
    /// requests use the same handlers with the same configuration.
    pub fn with_extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
        self.router = self.router.layer(Extension(value));
        self
    }

    /// Every registered method and path under `/api`, with its requirement.
    pub fn declared(&self) -> &[Declared] {
        &self.declared
    }

    /// The application: the declared routes under `/api`, and the web app's files on every
    /// other path.
    pub fn into_app(self, state: AppState, web_dist: &Path) -> Router {
        self.into_app_with_pages(state, web_dist, None)
    }

    /// The application, with the pages `pages` renders (the public Trust Center page,
    /// `robots.txt`, `sitemap.xml`) in place of the web app's `index.html` on the paths it owns.
    /// Every other page of the app tells crawlers not to index it: it is behind sign-in.
    pub fn into_app_with_pages(
        self,
        state: AppState,
        web_dist: &Path,
        pages: Option<PageRenderer>,
    ) -> Router {
        let security_headers = crate::security_headers::Policy::for_state(&state);
        let page = page_service(state.clone(), web_dist, Surface::App, pages);
        let api = self.api_router(state.clone());
        let well_known = well_known_service(api.clone());

        Router::new()
            .nest("/api", api)
            .nest_service("/.well-known", well_known)
            .nest_service("/assets", assets_service(web_dist))
            .fallback_service(ServeDir::new(web_dist).fallback(page))
            .layer(middleware::map_response(revalidate_page))
            .layer(middleware::from_fn(app_robots))
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let security_headers = security_headers.clone();
                let state = state.clone();
                async move {
                    let origins = crate::FrameOrigins::for_page(
                        &state,
                        request.method(),
                        request.uri(),
                        request.headers(),
                    )
                    .await;
                    let mut response = next.run(request).await;
                    if let Some(origins) = origins
                        && response
                            .headers()
                            .get(header::CONTENT_TYPE)
                            .is_some_and(|v| v.as_bytes().starts_with(b"text/html"))
                    {
                        response.extensions_mut().insert(origins);
                    }
                    security_headers.apply(response)
                }
            }))
            .layer(middleware::from_fn(crate::unread_body::middleware))
            .layer(middleware::from_fn(crate::request_id::middleware))
    }

    /// The public Trust Center site: only the site's workspace's public Trust Center routes under
    /// `/api`, the web app's assets, and the pages `pages` renders. Every other path answers 404,
    /// so sign-in, sessions and the workspace app do not exist on this listener. The site is read
    /// on every request, so an address chosen in the settings is served without a restart, and
    /// while there is none every API path answers 404. Where workspaces share the listener, the
    /// request's host name picks the site, and a host without one gets 404 on every path rather
    /// than another workspace's page. `self` holds public routes only.
    pub fn into_trust_center_site(
        self,
        state: AppState,
        web_dist: &Path,
        pages: PageRenderer,
    ) -> Router {
        assert!(
            self.declared
                .iter()
                .all(|route| matches!(route.requirement, Requirement::Public(_))),
            "the public Trust Center site serves public routes only"
        );
        let security_headers = crate::security_headers::Policy::for_state(&state);
        let policy = state.access.clone();
        let page = page_service(state.clone(), web_dist, Surface::TrustCenter, Some(pages));
        let api = self.api_router(state);

        Router::new()
            .nest("/api", api)
            .nest_service("/assets", assets_service(web_dist))
            .fallback_service(page)
            .layer(middleware::from_fn(
                move |mut request: Request, next: Next| {
                    let site = policy.trust_center_at(requested_host(&request).as_deref());
                    let shared = policy.trust_center_source() == Source::EachWorkspace;
                    async move {
                        let path = request.uri().path();
                        let api = path == "/api" || path.starts_with("/api/");
                        let own = site.as_ref().is_some_and(|site| {
                            path.strip_prefix("/api/public/trust-center/")
                                .and_then(|rest| rest.strip_prefix(site.workspace()))
                                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                        });
                        if api && !own {
                            return api_not_found().await.into_response();
                        }
                        match site {
                            // The page is rendered for the site checked here, not read again.
                            Some(site) => {
                                request.extensions_mut().insert(site);
                            }
                            None if shared => return StatusCode::NOT_FOUND.into_response(),
                            None => {}
                        }
                        next.run(request).await
                    }
                },
            ))
            .layer(middleware::from_fn(site_robots))
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let security_headers = security_headers.clone();
                async move { security_headers.apply(next.run(request).await) }
            }))
            .layer(middleware::from_fn(crate::unread_body::middleware))
            .layer(middleware::from_fn(crate::request_id::middleware))
    }

    fn api_router(self, state: AppState) -> Router {
        let default_throttle = crate::signin_throttle::SignInThrottle::default();
        let api = self
            .router
            .layer(middleware::from_fn(
                move |mut request: Request, next: Next| {
                    let default_throttle = default_throttle.clone();
                    async move {
                        if request
                            .extensions()
                            .get::<crate::signin_throttle::SignInThrottle>()
                            .is_none()
                        {
                            request.extensions_mut().insert(default_throttle);
                        }
                        next.run(request).await
                    }
                },
            ))
            .layer(Extension(state.clone()))
            // The public example's heavy reads, kept once answered; a no-op on any other server.
            .layer(middleware::from_fn_with_state(
                state.clone(),
                crate::read_only_cache::layer,
            ))
            .fallback(api_not_found)
            .layer(middleware::map_response(
                |mut response: Response| async move {
                    let cache = if response
                        .extensions()
                        .get::<StaticPublicDocument>()
                        .is_some()
                    {
                        "public, max-age=86400"
                    } else {
                        "no-store"
                    };
                    response
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
                    response
                },
            ))
            .layer(CompressionLayer::new().compress_when(compressible()))
            .with_state(state);
        // The API as the MCP server calls it from inside a request: the same routes and guards,
        // without the extension that reaches it, so it holds no reference to itself.
        // Axum prefers a fixed segment to a parameter, even if the sibling
        // uses another method. Index all prefixes, including nested resources.
        let mut fixed = std::collections::HashSet::new();
        for route in &self.declared {
            let mut prefix = String::new();
            for segment in route.path.split('/').skip(1) {
                prefix.push('/');
                if segment.starts_with('{') {
                    prefix.push_str("{}");
                } else {
                    prefix.push_str(segment);
                    fixed.insert(prefix.clone());
                }
            }
        }
        let internal = InternalApi {
            fixed: std::sync::Arc::new(fixed),
            ..Default::default()
        };
        if internal.router.set(api.clone()).is_err() {
            unreachable!("A new internal API is set once");
        }
        api.layer(Extension(internal))
    }
}

/// The web app's built assets. Their names carry a content hash, so a browser may keep them for
/// a year without asking again; the build writes Brotli and gzip copies next to each large file,
/// served as they are instead of compressing on every request.
fn assets_service(web_dist: &Path) -> Router {
    Router::new()
        .fallback_service(
            ServeDir::new(web_dist.join("assets"))
                .precompressed_br()
                .precompressed_gzip(),
        )
        .layer(middleware::map_response(
            |mut response: Response| async move {
                if response.status().is_success() {
                    response.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=31536000, immutable"),
                    );
                }
                response
            },
        ))
}

/// A page names the scripts of its own release, so a browser asks for it again on every visit:
/// without this header it would guess how long to keep it from the file's age, and show the old
/// interface for hours after an update. The file's date is left out, because going back to an
/// earlier release serves an older file, which a date comparison would call unchanged.
async fn revalidate_page(mut response: Response) -> Response {
    let headers = response.headers_mut();
    let is_page = headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/html"));
    if is_page && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.remove(header::LAST_MODIFIED);
    }
    response
}

/// The API's own routes, for a handler that calls them on behalf of its caller: the MCP server
/// calls the workspace's read routes as the member its AI assistant token belongs to, inside
/// `access::assistant::Assistant::reading`, and the routes of its tools that change the workspace
/// inside `Assistant::changing`. Every call passes the route's guard like a request from the
/// browser.
#[derive(Clone, Default)]
pub struct InternalApi {
    fixed: std::sync::Arc<std::collections::HashSet<String>>,
    router: std::sync::Arc<std::sync::OnceLock<Router>>,
}

/// What an internal call answered: its status and its body, cut at the limit it was read with.
pub struct InternalAnswer {
    pub status: StatusCode,
    pub body: axum::body::Bytes,
    /// The body was longer than the limit and is not in the answer.
    pub too_large: bool,
}

impl InternalApi {
    /// A tool parameter must never select a fixed sibling such as
    /// /program/offboarding/export. Check the encoded path before dispatch.
    pub fn matches_template(&self, template: &str, address: &str) -> bool {
        let mut actual = address
            .split('?')
            .next()
            .unwrap_or_default()
            .split('/')
            .skip(1);
        let mut prefix = String::new();
        for part in template
            .split('?')
            .next()
            .unwrap_or_default()
            .split('/')
            .skip(1)
        {
            let Some(segment) = actual.next() else {
                return false;
            };
            prefix.push('/');
            if part.starts_with('{') {
                let start = prefix.len();
                prefix.push_str(segment);
                if self.fixed.contains(&prefix) {
                    return false;
                }
                prefix.truncate(start);
                prefix.push_str("{}");
            } else if part == segment {
                prefix.push_str(part);
            } else {
                return false;
            }
        }
        actual.next().is_none()
    }

    /// Calls `GET /api{path_and_query}` and reads at most `limit` bytes of its answer.
    /// `extensions` are the calling request's: the deployment's settings and connector
    /// configurations reach the API through them, so the read answers as it would in the browser.
    pub async fn get(
        &self,
        path_and_query: &str,
        limit: usize,
        extensions: &axum::http::Extensions,
    ) -> Result<InternalAnswer, AppError> {
        self.call(Method::GET, path_and_query, None, limit, extensions)
            .await
    }

    /// Calls `POST /api{path}` with the JSON body `body`, and reads at most `limit` bytes of its
    /// answer, as `get` does.
    pub async fn post(
        &self,
        path: &str,
        body: &serde_json::Value,
        limit: usize,
        extensions: &axum::http::Extensions,
    ) -> Result<InternalAnswer, AppError> {
        self.call(Method::POST, path, Some(body), limit, extensions)
            .await
    }

    /// Sends a replacement through the same guarded router as a browser PUT.
    pub async fn put(
        &self,
        path: &str,
        body: &serde_json::Value,
        limit: usize,
        extensions: &axum::http::Extensions,
    ) -> Result<InternalAnswer, AppError> {
        self.call(Method::PUT, path, Some(body), limit, extensions)
            .await
    }

    async fn call(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&serde_json::Value>,
        limit: usize,
        extensions: &axum::http::Extensions,
    ) -> Result<InternalAnswer, AppError> {
        let response = self
            .dispatch(method, path_and_query, body, extensions, None)
            .await?;
        Self::collect(response, limit).await
    }

    async fn dispatch(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&serde_json::Value>,
        extensions: &axum::http::Extensions,
        origin: Option<&str>,
    ) -> Result<Response, AppError> {
        use tower::ServiceExt;

        let Some(router) = self.router.get().cloned() else {
            tracing::error!("The internal API was called before the router was built");
            return Err(AppError::internal(ErrorCode::AccessUnavailable));
        };
        let builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::ACCEPT, "application/json");
        let builder = match origin {
            Some(value) => builder.header(header::ORIGIN, value),
            None => builder,
        };
        let request = match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string())),
            None => builder.body(axum::body::Body::empty()),
        }
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        let mut request = request;
        let carried = request.extensions_mut();
        *carried = extensions.clone();
        // What routing set for the calling request describes its path, not this one's.
        carried.remove::<axum::extract::OriginalUri>();
        carried.remove::<axum::extract::MatchedPath>();
        carried.remove::<axum::extract::NestedPath>();
        let Ok(response) = router.oneshot(request).await;
        Ok(response)
    }

    async fn collect(response: Response, limit: usize) -> Result<InternalAnswer, AppError> {
        let status = response.status();
        match axum::body::to_bytes(response.into_body(), limit).await {
            Ok(body) => Ok(InternalAnswer {
                status,
                body,
                too_large: false,
            }),
            Err(error) => {
                let too_large = std::error::Error::source(&error)
                    .is_some_and(|source| source.to_string().contains("length limit exceeded"));
                if !too_large {
                    tracing::warn!(error = %error, "An internal read's answer could not be read");
                }
                Ok(InternalAnswer {
                    // An answer that broke off is a failure to try again, not one to narrow.
                    status: if too_large {
                        status
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    },
                    body: axum::body::Bytes::new(),
                    too_large,
                })
            }
        }
    }
}

/// What the app tells crawlers: index only the public Trust Center pages and the files that
/// describe them; everything else is the workspace app behind sign-in.
pub const NOINDEX: &str = "noindex, nofollow";

async fn app_robots(request: Request, next: Next) -> Response {
    let indexable = is_public_page(Surface::App, request.uri().path());
    let mut response = next.run(request).await;
    if !indexable && !response.headers().contains_key(X_ROBOTS_TAG) {
        response
            .headers_mut()
            .insert(X_ROBOTS_TAG, HeaderValue::from_static(NOINDEX));
    }
    response
}

/// On the Trust Center site only the page itself is for search: its API answers, downloads and
/// 404s are not.
async fn site_robots(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let indexable = matches!(path, "/" | "/index.html" | "/robots.txt" | "/sitemap.xml")
        || path.starts_with("/assets/");
    let mut response = next.run(request).await;
    if (!indexable || response.status() == StatusCode::NOT_FOUND)
        && !response.headers().contains_key(X_ROBOTS_TAG)
    {
        response
            .headers_mut()
            .insert(X_ROBOTS_TAG, HeaderValue::from_static(NOINDEX));
    }
    response
}

/// The response header crawlers read for files they cannot carry a meta tag in.
pub const X_ROBOTS_TAG: header::HeaderName = header::HeaderName::from_static("x-robots-tag");

/// The service behind every path that is neither the API nor a file of the web app: the page
/// renderer's page when it owns the path, otherwise the web app (on the app) or 404 (on the site).
fn page_service(
    state: AppState,
    web_dist: &Path,
    surface: Surface,
    pages: Option<PageRenderer>,
) -> impl tower::Service<
    Request,
    Response = Response,
    Error = std::convert::Infallible,
    Future = impl Send + 'static,
> + Clone
+ Send
+ Sync
+ 'static {
    let web_dist = web_dist.to_path_buf();
    tower::service_fn(move |request: Request| {
        let state = state.clone();
        let web_dist = web_dist.clone();
        let pages = pages.clone();
        async move {
            let readable = request.method() == Method::GET || request.method() == Method::HEAD;
            // The public registration page is a client-rendered form. Prevent the ordinary
            // SPA fallback from serving it on a private or invitation-only installation.
            if request.uri().path().trim_end_matches('/') == "/signup"
                && (!readable || surface != Surface::App || !state.access.signup_enabled())
            {
                return Ok(api_not_found().await.into_response());
            }
            if readable
                && surface == Surface::App
                && let Some(page) = app_page_without_slash(request.uri().path())
            {
                return Ok(Redirect::permanent(page).into_response());
            }
            if readable
                && is_public_page(surface, request.uri().path())
                && let Some(pages) = pages
            {
                let page = PageRequest {
                    surface,
                    site: request.extensions().get::<TrustCenterSite>().cloned(),
                    path: request.uri().path().to_owned(),
                    web_dist: web_dist.clone(),
                    email_enabled: request
                        .extensions()
                        .get::<crate::outbound_mail::Mailer>()
                        .is_some(),
                };
                if let Some(response) = pages(state, page).await {
                    return Ok(response);
                }
            }
            Ok(match surface {
                Surface::App => {
                    use tower::ServiceExt as _;
                    match ServeFile::new(web_dist.join("index.html"))
                        .oneshot(request)
                        .await
                    {
                        Ok(response) => response.map(axum::body::Body::new),
                        Err(never) => match never {},
                    }
                }
                Surface::TrustCenter => StatusCode::NOT_FOUND.into_response(),
            })
        }
    })
}

/// The responses the API compresses for a client that accepts it.
fn compressible() -> impl Predicate + Send + Sync + 'static {
    let [zip, pdf, bytes, office] = SENT_AS_STORED.map(NotForContentType::const_new);
    DefaultPredicate::new()
        .and(zip)
        .and(pdf)
        .and(bytes)
        .and(office)
}

async fn api_not_found() -> AppError {
    crate::errors::not_found()
}

/// The documents an OAuth client reads at the deployment's root (RFC 8414, RFC 9728) before it
/// knows any other address, each answered by the public API route beside it. Every other
/// `/.well-known/` path answers 404.
pub const WELL_KNOWN: [(&str, &str); 3] = [
    // The MCP server's protected resource metadata, at the root and under the server's path.
    ("/oauth-protected-resource", "/oauth/protected-resource"),
    (
        "/oauth-protected-resource/api/v1/mcp",
        "/oauth/protected-resource",
    ),
    // The authorization server metadata of the deployment, which is its own issuer.
    ("/oauth-authorization-server", "/oauth/authorization-server"),
];

/// Serves [`WELL_KNOWN`] under `/.well-known` from the API's own routes, guards included.
fn well_known_service(
    api: Router,
) -> impl tower::Service<
    Request,
    Response = Response,
    Error = std::convert::Infallible,
    Future = impl Send + 'static,
> + Clone
+ Send
+ Sync
+ 'static {
    tower::service_fn(move |mut request: Request| {
        let api = api.clone();
        async move {
            use tower::ServiceExt;

            let target = WELL_KNOWN
                .iter()
                .find(|(path, _)| *path == request.uri().path())
                .map(|(_, target)| *target);
            let Some(target) = target else {
                return Ok(api_not_found().await.into_response());
            };
            *request.uri_mut() = axum::http::Uri::from_static(target);
            api.oneshot(request).await
        }
    })
}

/// The path with every parameter replaced by `value`: the router and the contract may name the
/// same parameter differently (`{draft_id}` and `{draftId}`).
pub fn with_parameters(path: &str, value: &str) -> String {
    let mut replaced = String::with_capacity(path.len());
    let mut in_parameter = false;
    for character in path.chars() {
        match character {
            '{' => {
                in_parameter = true;
                replaced.push_str(value);
            }
            '}' => in_parameter = false,
            _ if in_parameter => {}
            _ => replaced.push(character),
        }
    }
    replaced
}

/// The contract extension naming each operation's required capability.
pub const CAPABILITY_EXTENSION: &str = "x-required-capability";

/// Adds to the contract, on each declared route, the capability it requires (`public` for a
/// route that needs no session) and the refusals the guard gives: 401 without a current session,
/// [`WRONG_ROLE`] for a member the route does not admit, and 409 (`collection_paused`) on
/// collecting routes while a restored or drill installation has collection paused. A route that
/// answers guard refusals as a page describes its 303 redirects (including `collection_paused` on
/// collecting page routes). A token route names the API token scheme and its refusals: 401
/// without a current token, 403 for a scope the token does not hold, and 429 past the rate limit.
pub fn document(contract: &mut utoipa::openapi::OpenApi, declared: &[Declared]) {
    use utoipa::openapi::{
        ContentBuilder, Ref, RefOr, ResponseBuilder,
        extensions::ExtensionsBuilder,
        path::Operation,
        security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme},
    };
    let mut platform_routes = false;
    let mut token_routes = false;
    let refusal = |description: &str| {
        RefOr::T(
            ResponseBuilder::new()
                .description(description)
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(Ref::from_schema_name("ApiError")))
                        .build(),
                )
                .build(),
        )
    };
    let add = |operation: &mut Operation, status: StatusCode, description: &str| {
        let responses = &mut operation.responses.responses;
        match responses.get_mut(status.as_str()) {
            Some(RefOr::T(response)) if !response.description.contains(description) => {
                response.description = format!(
                    "{}; or {}",
                    response.description,
                    description.to_lowercase()
                );
            }
            Some(_) => {}
            None => {
                responses.insert(status.as_str().to_owned(), refusal(description));
            }
        }
    };
    let documented: std::collections::HashMap<String, String> = contract
        .paths
        .paths
        .keys()
        .map(|path| (with_parameters(path, "{}"), path.clone()))
        .collect();
    for route in declared {
        let Some(item) = documented
            .get(&with_parameters(&format!("/api{}", route.path), "{}"))
            .and_then(|path| contract.paths.paths.get_mut(path))
        else {
            continue;
        };
        let operation = match route.method {
            Method::GET => item.get.as_mut(),
            Method::POST => item.post.as_mut(),
            Method::PUT => item.put.as_mut(),
            Method::PATCH => item.patch.as_mut(),
            Method::DELETE => item.delete.as_mut(),
            _ => None,
        };
        let Some(operation) = operation else {
            continue;
        };
        let capability = ExtensionsBuilder::new()
            .add(CAPABILITY_EXTENSION, route.requirement.capability_label())
            .build();
        match operation.extensions.as_mut() {
            Some(extensions) => extensions.merge(capability),
            None => operation.extensions = Some(capability),
        }
        if route.requirement.admits().is_some() && route.refusal_answer != RefusalAnswer::Page {
            add(
                operation,
                StatusCode::UNAUTHORIZED,
                "A current session is required",
            );
            add(
                operation,
                WRONG_ROLE,
                "The route does not admit the member's role",
            );
        }
        if route.require_active_collection {
            let description = "Collection is paused until an administrator confirms this restored installation (collection_paused)";
            if route.refusal_answer == RefusalAnswer::Page {
                let responses = &mut operation.responses.responses;
                match responses.get_mut(StatusCode::SEE_OTHER.as_str()) {
                    Some(RefOr::T(response))
                        if !response
                            .description
                            .contains(crate::installation_identity::COLLECTION_PAUSED_ERROR) =>
                    {
                        response.description = format!(
                            "{}; or {}",
                            response.description,
                            description.to_lowercase()
                        );
                    }
                    Some(_) => {}
                    None => {
                        responses.insert(
                            StatusCode::SEE_OTHER.as_str().to_owned(),
                            RefOr::T(ResponseBuilder::new().description(description).build()),
                        );
                    }
                }
            } else {
                add(operation, StatusCode::CONFLICT, description);
            }
        }
        if let Requirement::Platform(_) = route.requirement {
            add(
                operation,
                StatusCode::UNAUTHORIZED,
                "A platform key is required",
            );
            add(
                operation,
                StatusCode::TOO_MANY_REQUESTS,
                "Platform request limit reached",
            );
            add(
                operation,
                StatusCode::NOT_FOUND,
                "Unavailable in this deployment or unknown target",
            );
            operation.security = Some(vec![SecurityRequirement::new(
                "platformKey",
                Vec::<String>::new(),
            )]);
            platform_routes = true;
        }
        if let Requirement::Token(_) = route.requirement {
            add(
                operation,
                StatusCode::UNAUTHORIZED,
                "A current API token is required: the token is missing, unknown, expired or revoked",
            );
            add(
                operation,
                api_tokens::SCOPE_NOT_GRANTED,
                "The token's scopes do not include this route",
            );
            add(
                operation,
                StatusCode::TOO_MANY_REQUESTS,
                "The token made more requests this minute than the server allows; Retry-After says when to try again",
            );
            operation.security = Some(vec![SecurityRequirement::new(
                API_TOKEN_SCHEME,
                Vec::<String>::new(),
            )]);
            token_routes = true;
        }
    }
    if platform_routes {
        contract
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "platformKey",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .description(Some("Mounted deployment key for shared hosting only"))
                        .build(),
                ),
            );
    }
    if token_routes {
        contract
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                API_TOKEN_SCHEME,
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .description(Some(
                            "An API token a workspace administrator created: `oct_`, its public part, `_` and its secret part",
                        ))
                        .build(),
                ),
            );
    }
}

/// The contract's name of the API token security scheme.
pub const API_TOKEN_SCHEME: &str = "apiToken";

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        body::Body,
        http::{Request, header},
    };
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use super::{Requirement::Public, *};
    use crate::access::AccessPolicy;

    fn state_without_a_database() -> AppState {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:9/unused")
            .unwrap();
        AppState {
            pool,
            evidence_store: None,
            access: AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap(),
            oidc: None,
            github: None,
        }
    }

    #[tokio::test]
    async fn downloads_go_out_as_stored_and_other_answers_are_compressed() {
        let state = state_without_a_database();
        let answers = [
            ("json", "application/json"),
            ("zip", "application/zip"),
            ("pdf", "application/pdf"),
            ("bytes", "application/octet-stream"),
            (
                "docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
            (
                "pptx",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            ),
            (
                "xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
        ];
        let routes = answers
            .iter()
            .fold(ApiRoutes::new(), |routes, (name, kind)| {
                let kind = *kind;
                routes.route(
                    &format!("/{name}"),
                    get(Public("a test answer"), move || async move {
                        ([(header::CONTENT_TYPE, kind)], vec![b'a'; 4096])
                    }),
                )
            });
        let dist = tempfile::tempdir().unwrap();
        let app = routes.into_app(state, dist.path());
        for (name, kind) in answers {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/api/{name}"))
                        .header(header::ACCEPT_ENCODING, "gzip")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            let encoding = response.headers().get(header::CONTENT_ENCODING).cloned();
            let expected = (kind == "application/json").then_some(HeaderValue::from_static("gzip"));
            assert_eq!(encoding, expected, "{kind}");
        }
    }

    type Asked = Arc<Mutex<Vec<(Surface, String)>>>;

    /// A renderer that answers every path it is handed and records which paths that were.
    fn recording_renderer() -> (PageRenderer, Asked) {
        let asked = Asked::default();
        let record = asked.clone();
        let pages: PageRenderer = Arc::new(
            move |_state: AppState,
                  request: PageRequest|
                  -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Option<Response>> + Send>,
            > {
                record.lock().unwrap().push((request.surface, request.path));
                Box::pin(async { Some((StatusCode::OK, "a rendered page").into_response()) })
            },
        );
        (pages, asked)
    }

    async fn send(router: &Router, method: Method, path: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn web_build() -> tempfile::TempDir {
        let dist = tempfile::tempdir().unwrap();
        std::fs::write(dist.path().join("index.html"), "the web app").unwrap();
        dist
    }

    #[tokio::test]
    async fn the_renderer_is_asked_only_for_the_reviewed_pages_of_each_surface() {
        let dist = web_build();
        let (app_pages, app_asked) = recording_renderer();
        let app = ApiRoutes::new().into_app_with_pages(
            state_without_a_database(),
            dist.path(),
            Some(app_pages),
        );
        let (site_pages, site_asked) = recording_renderer();
        let site = ApiRoutes::new().into_trust_center_site(
            state_without_a_database(),
            dist.path(),
            site_pages,
        );
        // Each surface: the router, what it asked, a reviewed path, paths that are not, and the
        // status an unreviewed path gets once the renderer is not asked.
        let surfaces = [
            (
                Surface::App,
                &app,
                &app_asked,
                "/trust/acme",
                ["/controls", "/trust/", "/trust/acme/x"],
                StatusCode::OK,
            ),
            (
                Surface::TrustCenter,
                &site,
                &site_asked,
                "/",
                ["/controls", "/trust/acme", "/index.htm"],
                StatusCode::NOT_FOUND,
            ),
        ];
        for (surface, router, asked, listed, unlisted, unlisted_status) in surfaces {
            for method in [Method::GET, Method::HEAD] {
                asked.lock().unwrap().clear();
                let response = send(router, method.clone(), listed).await;
                assert_eq!(
                    response.status(),
                    StatusCode::OK,
                    "{surface:?} {method} {listed}"
                );
                assert_eq!(
                    *asked.lock().unwrap(),
                    [(surface, listed.to_owned())],
                    "{surface:?} {method} {listed}"
                );
                for path in unlisted {
                    asked.lock().unwrap().clear();
                    let response = send(router, method.clone(), path).await;
                    assert_eq!(
                        response.status(),
                        unlisted_status,
                        "{surface:?} {method} {path}"
                    );
                    assert!(
                        asked.lock().unwrap().is_empty(),
                        "{surface:?} {method} {path} reached the renderer"
                    );
                }
            }
            asked.lock().unwrap().clear();
            send(router, Method::POST, listed).await;
            assert!(
                asked.lock().unwrap().is_empty(),
                "{surface:?} POST {listed} reached the renderer"
            );
        }
    }

    #[tokio::test]
    async fn the_app_lets_crawlers_index_only_the_pages_it_renders() {
        let dist = web_build();
        let (pages, asked) = recording_renderer();
        let app = ApiRoutes::new().into_app_with_pages(
            state_without_a_database(),
            dist.path(),
            Some(pages),
        );
        let noindex = |response: &Response| {
            response
                .headers()
                .get(X_ROBOTS_TAG)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        for path in ["/trust/acme", "/robots.txt", "/sitemap.xml"] {
            let response = send(&app, Method::GET, path).await;
            assert_eq!(noindex(&response), None, "{path}");
        }
        for path in ["/trust/", "/trust/a/b", "/trust/acme/x", "/controls"] {
            let response = send(&app, Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(noindex(&response).as_deref(), Some(NOINDEX), "{path}");
        }

        // The copy of a link that ends in a slash moves to the page's one address.
        asked.lock().unwrap().clear();
        for method in [Method::GET, Method::HEAD] {
            let response = send(&app, method.clone(), "/trust/acme/").await;
            assert_eq!(
                response.status(),
                StatusCode::PERMANENT_REDIRECT,
                "{method}"
            );
            assert_eq!(
                response.headers()[header::LOCATION],
                "/trust/acme",
                "{method}"
            );
        }
        assert!(asked.lock().unwrap().is_empty());
        // Only a workspace ID gets it: a segment that cannot be one answers like any other path.
        for path in ["/trust/a/b/", "/trust/ACME/", "/trust/%2e%2e/"] {
            for method in [Method::GET, Method::HEAD] {
                let response = send(&app, method.clone(), path).await;
                assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
                assert!(
                    !response.headers().contains_key(header::LOCATION),
                    "{method} {path} redirects"
                );
                assert_eq!(
                    noindex(&response).as_deref(),
                    Some(NOINDEX),
                    "{method} {path}"
                );
            }
        }
        assert!(asked.lock().unwrap().is_empty());
    }

    #[test]
    fn document_adds_collection_paused_refusal_to_collecting_routes() {
        use utoipa::openapi::{
            OpenApiBuilder, PathsBuilder, ResponseBuilder,
            path::{HttpMethod, OperationBuilder, PathItemBuilder},
        };

        let mut contract = OpenApiBuilder::new()
            .paths(
                PathsBuilder::new()
                    .path(
                        "/api/collect/no-409",
                        PathItemBuilder::new()
                            .operation(HttpMethod::Post, OperationBuilder::new().build())
                            .build(),
                    )
                    .path(
                        "/api/collect/with-409",
                        PathItemBuilder::new()
                            .operation(
                                HttpMethod::Post,
                                OperationBuilder::new()
                                    .response(
                                        "409",
                                        ResponseBuilder::new()
                                            .description("Already running")
                                            .build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .path(
                        "/api/collect/page",
                        PathItemBuilder::new()
                            .operation(
                                HttpMethod::Post,
                                OperationBuilder::new()
                                    .response(
                                        "303",
                                        ResponseBuilder::new()
                                            .description("Back to the connector screen")
                                            .build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .path(
                        "/api/non-collecting",
                        PathItemBuilder::new()
                            .operation(HttpMethod::Post, OperationBuilder::new().build())
                            .build(),
                    )
                    .build(),
            )
            .build();

        let declared = vec![
            Declared {
                method: Method::POST,
                path: "/collect/no-409".to_owned(),
                handler: "",
                requirement: Requirement::Members(ADMINISTER),
                refusal_answer: RefusalAnswer::Json,
                require_active_collection: true,
            },
            Declared {
                method: Method::POST,
                path: "/collect/with-409".to_owned(),
                handler: "",
                requirement: Requirement::Members(ADMINISTER),
                refusal_answer: RefusalAnswer::Json,
                require_active_collection: true,
            },
            Declared {
                method: Method::POST,
                path: "/collect/page".to_owned(),
                handler: "",
                requirement: Requirement::Members(ADMINISTER),
                refusal_answer: RefusalAnswer::Page,
                require_active_collection: true,
            },
            Declared {
                method: Method::POST,
                path: "/non-collecting".to_owned(),
                handler: "",
                requirement: Requirement::Members(ADMINISTER),
                refusal_answer: RefusalAnswer::Json,
                require_active_collection: false,
            },
        ];

        document(&mut contract, &declared);
        let value = serde_json::to_value(&contract).unwrap();

        let no_409 = &value["paths"]["/api/collect/no-409"]["post"]["responses"]["409"];
        assert!(
            no_409["description"]
                .as_str()
                .unwrap()
                .contains("collection_paused")
        );
        assert_eq!(
            no_409["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ApiError"
        );

        let with_409 =
            value["paths"]["/api/collect/with-409"]["post"]["responses"]["409"]["description"]
                .as_str()
                .unwrap();
        assert!(with_409.contains("Already running"));
        assert!(with_409.contains("collection_paused"));

        let page = &value["paths"]["/api/collect/page"]["post"]["responses"];
        assert!(
            page["303"]["description"]
                .as_str()
                .unwrap()
                .contains("collection_paused")
        );
        assert!(page.get("409").is_none());

        assert!(
            value["paths"]["/api/non-collecting"]["post"]["responses"]
                .get("409")
                .is_none()
        );
    }

    #[test]
    fn patch_routes_are_declared_and_documented_with_capability_and_refusals() {
        use utoipa::openapi::{
            OpenApiBuilder, PathsBuilder,
            path::{HttpMethod, OperationBuilder, PathItemBuilder},
        };

        let routes = ApiRoutes::new().route(
            "/items/{id}",
            patch(Requirement::Members(ADMINISTER), || async {
                StatusCode::OK
            })
            .delete(Requirement::Members(ADMINISTER), || async {
                StatusCode::OK
            }),
        );
        assert_eq!(routes.declared().len(), 2);
        assert!(
            routes
                .declared()
                .iter()
                .all(|route| route.requirement == Requirement::DirectMembers(ADMINISTER))
        );
        assert_eq!(routes.declared()[0].method, Method::PATCH);
        assert_eq!(routes.declared()[1].method, Method::DELETE);

        let mut contract = OpenApiBuilder::new()
            .paths(
                PathsBuilder::new()
                    .path(
                        "/api/items/{id}",
                        PathItemBuilder::new()
                            .operation(HttpMethod::Patch, OperationBuilder::new().build())
                            .operation(HttpMethod::Delete, OperationBuilder::new().build())
                            .build(),
                    )
                    .build(),
            )
            .build();
        document(&mut contract, routes.declared());
        let value = serde_json::to_value(&contract).unwrap();
        let patch_op = &value["paths"]["/api/items/{id}"]["patch"];
        assert_eq!(
            patch_op[CAPABILITY_EXTENSION],
            "workspace_administration:workspace"
        );
        assert!(patch_op["responses"].get("401").is_some());
        assert!(patch_op["responses"].get("403").is_some());
    }
}
