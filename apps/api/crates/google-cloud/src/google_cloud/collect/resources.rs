//! Resource names are collected alongside the decisions, never parsed from observation text.
use super::{Project, ProjectRef, is_safe_path_segment, valid_nested_resource};
use crate::connector_contract::{FAILING_RESOURCES_MAX, FailingResource};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Resources {
    names: BTreeSet<String>,
    incomplete: bool,
}

impl Resources {
    pub(crate) fn unknown(&mut self) {
        self.incomplete = true;
    }

    fn record(&mut self, name: String) {
        if self.incomplete {
            return;
        }
        if name.chars().count() > 256 || !name.split('/').all(is_safe_path_segment) {
            self.unknown();
            return;
        }
        self.names.insert(name);
        if self.names.len() > FAILING_RESOURCES_MAX {
            self.unknown();
        }
    }

    pub(crate) fn child(&mut self, project: &Project, kind: &str, id: Option<&str>) {
        if let Some(id) = id.filter(|id| is_safe_path_segment(id)) {
            self.record(format!("projects/{}/{kind}/{id}", project.id));
        } else {
            self.unknown();
        }
    }

    pub(crate) fn nested(&mut self, project: &Project, path: &[&str], name: Option<&str>) {
        let target = ProjectRef {
            id: &project.id,
            number: project.number.as_deref(),
        };
        if let Some(relative) = name
            .and_then(|raw| valid_nested_resource(raw, target, path))
            .and_then(|raw| target.relative_resource_path(raw))
        {
            self.record(format!("projects/{}/{relative}", project.id));
        } else {
            self.unknown();
        }
    }

    pub(crate) fn vm(&mut self, project: &Project, vm: &Value) {
        let zone = vm["zone"].as_str().and_then(|z| z.rsplit('/').next());
        if let Some(zone) = zone.filter(|z| is_safe_path_segment(z)) {
            self.child(
                project,
                &format!("zones/{zone}/instances"),
                vm["name"].as_str(),
            );
        } else {
            self.unknown();
        }
    }

    pub(crate) fn finish(self) -> Option<Vec<FailingResource>> {
        (!self.incomplete && !self.names.is_empty()).then(|| {
            self.names
                .into_iter()
                .map(|name| FailingResource::new(name.clone(), name))
                .collect()
        })
    }

    pub(crate) fn finding(&mut self, project: &Project, name: Option<&str>) {
        let path: &[&str] = if name.is_some_and(|s| s.contains("/locations/")) {
            &["sources", "locations", "findings"]
        } else {
            &["sources", "findings"]
        };
        self.nested(project, path, name);
    }

    // SCC reports the affected resource as //service.googleapis.com/projects/... .
    pub(crate) fn target(&mut self, project: &Project, name: Option<&str>) {
        let target = ProjectRef {
            id: &project.id,
            number: project.number.as_deref(),
        };
        if let Some((service, path)) = name
            .and_then(|n| n.strip_prefix("//"))
            .and_then(|n| n.split_once('/'))
            && service.ends_with(".googleapis.com")
            && service
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && let Some(relative) = target.relative_resource_path(path)
            && relative.contains('/')
        {
            self.record(format!("{service}/projects/{}/{relative}", project.id));
        } else {
            self.unknown();
        }
    }

    pub(crate) fn app_version(&mut self, project: &Project, name: Option<&str>) {
        if let Some(name) = name
            && let ["apps", id, "services", _, "versions", _] =
                name.split('/').collect::<Vec<_>>().as_slice()
            && *id == project.id
        {
            self.record(name.to_owned());
        } else {
            self.unknown();
        }
    }

    pub(crate) fn cluster(&mut self, project: &Project, cluster: &Value, pool: Option<&Value>) {
        let location = cluster["location"]
            .as_str()
            .or_else(|| cluster["zone"].as_str());
        let Some((location, id)) = location
            .zip(cluster["name"].as_str())
            .filter(|(loc, id)| is_safe_path_segment(loc) && is_safe_path_segment(id))
        else {
            self.unknown();
            return;
        };
        let kind = format!("locations/{location}/clusters");
        if let Some(pool) = pool {
            self.child(
                project,
                &format!("{kind}/{id}/nodePools"),
                pool["name"].as_str(),
            );
        } else {
            self.child(project, &kind, Some(id));
        }
    }

    pub(crate) fn vault(&mut self, project: &Project, name: &str) {
        self.nested(project, &["locations", "backupVaults"], Some(name));
    }

    pub(crate) fn association(&mut self, project: &Project, name: &str) {
        self.nested(
            project,
            &["locations", "backupPlanAssociations"],
            Some(name),
        );
    }

    pub(crate) fn key(&mut self, project: &Project, account: &str, id: &str) {
        if is_safe_path_segment(account) {
            self.child(
                project,
                &format!("serviceAccounts/{account}/keys"),
                Some(id),
            );
        } else {
            self.unknown();
        }
    }

    // Public grants, groups and user addresses do not name a Google Cloud resource.
    pub(crate) fn principal(&mut self, project: &Project, member: &str) {
        let email = super::super::critical_tests::parse_service_account_member(member);
        self.child(
            project,
            "serviceAccounts",
            email
                .as_deref()
                .filter(|s| super::super::valid_service_account(s)),
        );
    }
}
