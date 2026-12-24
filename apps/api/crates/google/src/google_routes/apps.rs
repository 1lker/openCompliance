//! The apps people sign in to with Google, kept only to suggest vendors for the vendor register.
//! The administrator turns it on at consent, which asks Google for one more read-only scope.

use open_compliance_connectors::vendor_apps::{App, AppsRead, READ_BUDGET};
use open_compliance_google_workspace::{Directory, oauth::DirectoryGrant, signed_in_apps::SCOPE};

/// What a run whose access token could not be obtained says of the apps.
pub(crate) fn unread(granted: &[String]) -> AppsRead {
    if granted.iter().any(|scope| scope == SCOPE) {
        AppsRead::Failed
    } else {
        AppsRead::NotGranted
    }
}

/// Lists the apps when the optional scope is granted, within its own short budget.
pub(crate) async fn read(
    access: &DirectoryGrant,
    directory: &Directory,
    granted: &[String],
) -> AppsRead {
    let unread = unread(granted);
    if unread == AppsRead::NotGranted {
        return unread;
    }
    match access.signed_in_apps(directory, READ_BUDGET).await {
        Ok(names) => AppsRead::Read(
            names
                .into_iter()
                // Anyone can name an app anything, also after a person. Only a vendor the starter
                // catalog knows is kept, under the catalog's name.
                .map(|name| App {
                    name,
                    is_custom: true,
                })
                .collect(),
        ),
        Err(_) => unread,
    }
}
