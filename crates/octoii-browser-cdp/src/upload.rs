use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use octoii_browser_core::BrowserError;

/// Directories selected by the browser operator for file uploads.
#[derive(Debug, Clone, Default)]
pub struct UploadPolicy(Arc<[PathBuf]>);

impl UploadPolicy {
    /// Resolve the configured directories once, before serving browser requests.
    ///
    /// # Errors
    /// Returns a policy error if a directory does not exist or cannot be resolved.
    pub fn new(directories: &[PathBuf]) -> Result<Self, BrowserError> {
        let mut roots = Vec::with_capacity(directories.len());
        for directory in directories {
            let root = fs::canonicalize(directory).map_err(|_| invalid_directory())?;
            if !root.is_dir() {
                return Err(invalid_directory());
            }
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        Ok(Self(roots.into()))
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.0.is_empty()
    }

    pub(crate) async fn authorize(&self, paths: &[String]) -> Result<Vec<String>, BrowserError> {
        if !self.is_enabled() {
            return Err(BrowserError::PolicyDenied("file uploads require an approved directory".into()));
        }
        let mut allowed = Vec::with_capacity(paths.len());
        for path in paths {
            let canonical = tokio::fs::canonicalize(Path::new(path)).await.map_err(|_| denied())?;
            if !self.0.iter().any(|root| canonical.starts_with(root))
                || !tokio::fs::symlink_metadata(&canonical)
                    .await
                    .is_ok_and(|metadata| metadata.is_file())
            {
                return Err(denied());
            }
            allowed.push(canonical.into_os_string().into_string().map_err(|_| denied())?);
        }
        Ok(allowed)
    }
}

fn invalid_directory() -> BrowserError {
    BrowserError::PolicyDenied("upload directories must be existing directories".into())
}

fn denied() -> BrowserError {
    BrowserError::PolicyDenied("upload path is outside approved directories or is not a regular file".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[tokio::test]
    async fn uploads_allow_only_canonical_regular_files_inside_selected_directories() {
        let temp = tempfile::tempdir().unwrap();
        let approved = temp.path().join("approved");
        let outside = temp.path().join("approved-other");
        fs::create_dir(&approved).unwrap();
        fs::create_dir(&outside).unwrap();
        let file = approved.join("fixture.txt");
        let private = outside.join("test-data.txt");
        fs::write(&file, "fixture").unwrap();
        fs::write(&private, "synthetic test data").unwrap();
        let escape = approved.join("escape");
        symlink(&private, &escape).unwrap();
        let alias = approved.join("alias");
        symlink(&file, &alias).unwrap();
        let inputs = |path: &Path| vec![path.to_str().unwrap().to_owned()];
        assert!(matches!(
            UploadPolicy::default().authorize(&inputs(&file)).await,
            Err(BrowserError::PolicyDenied(_))
        ));
        assert!(UploadPolicy::new(std::slice::from_ref(&file)).is_err());
        let policy = UploadPolicy::new(std::slice::from_ref(&approved)).unwrap();
        for denied in [&private, &escape, &approved, &approved.join("missing")] {
            assert!(matches!(
                policy.authorize(&inputs(denied)).await,
                Err(BrowserError::PolicyDenied(_))
            ));
        }
        assert_eq!(
            policy.authorize(&inputs(&file)).await.unwrap(),
            inputs(&file.canonicalize().unwrap())
        );
        assert_eq!(
            policy.authorize(&inputs(&alias)).await.unwrap(),
            inputs(&file.canonicalize().unwrap())
        );
    }
}
