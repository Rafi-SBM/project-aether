//! Supervisor-side path authorization. Workers must only receive paths that have
//! been resolved and checked by this broker.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use anyhow::{bail, Context, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    pub requested: PathBuf,
    pub canonical_parent: PathBuf,
    pub resolved: PathBuf,
    pub exists: bool,
}

#[derive(Debug, Clone)]
pub struct PathBroker {
    roots: Vec<PathBuf>,
    denied: Vec<PathBuf>,
}

impl PathBroker {
    /// Roots are canonicalized once by the supervisor. An empty list intentionally
    /// grants no access; callers must make an explicit scope decision.
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Result<Self> {
        let roots = roots
            .into_iter()
            .map(|root| {
                fs::canonicalize(&root)
                    .with_context(|| format!("invalid allowed root {}", root.display()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            roots,
            denied: Vec::new(),
        })
    }

    pub fn new_with_denied(
        roots: impl IntoIterator<Item = PathBuf>,
        denied: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self> {
        let mut broker = Self::new(roots)?;
        broker.denied = denied
            .into_iter()
            .map(|path| {
                fs::canonicalize(&path)
                    .with_context(|| format!("invalid denied root {}", path.display()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(broker)
    }

    pub fn resolve(&self, requested: &Path) -> Result<ResolvedPath> {
        if requested.as_os_str().is_empty()
            || requested
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            bail!("path traversal is not permitted: {}", requested.display());
        }
        let requested = if requested.is_absolute() {
            requested.to_owned()
        } else {
            std::env::current_dir()?.join(requested)
        };
        let (existing, tail) = nearest_existing_ancestor(&requested)?;
        let canonical_parent = fs::canonicalize(&existing)
            .with_context(|| format!("failed resolving {}", existing.display()))?;
        let resolved = tail
            .iter()
            .fold(canonical_parent.clone(), |path, part| path.join(part));
        if self.denied.iter().any(|root| resolved.starts_with(root)) {
            bail!("path is explicitly denied: {}", requested.display());
        }
        if !self.roots.iter().any(|root| resolved.starts_with(root)) {
            bail!("path is outside the granted scope: {}", requested.display());
        }
        Ok(ResolvedPath {
            requested,
            canonical_parent,
            exists: resolved.exists(),
            resolved,
        })
    }
}

fn nearest_existing_ancestor(path: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    let mut current = path;
    let mut tail = Vec::new();
    while !current.exists() {
        let name = current
            .file_name()
            .context("path has no existing ancestor")?;
        tail.push(PathBuf::from(name));
        current = current.parent().context("path has no existing ancestor")?;
    }
    tail.reverse();
    Ok((current.to_owned(), tail))
}

#[cfg(test)]
mod tests {
    use super::PathBroker;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn rejects_traversal_and_scope_escapes() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let broker = PathBroker::new(vec![root.path().to_owned()]).unwrap();
        assert!(broker.resolve(&root.path().join("../outside")).is_err());
        assert!(broker.resolve(&outside.path().join("file")).is_err());
    }

    #[test]
    fn rejects_explicit_denied_root_even_when_allowed() {
        let root = tempdir().unwrap();
        let denied = root.path().join("private");
        fs::create_dir_all(&denied).unwrap();
        let broker =
            PathBroker::new_with_denied(vec![root.path().to_owned()], vec![denied.clone()])
                .unwrap();
        assert!(broker.resolve(&denied.join("secret.txt")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let link = root.path().join("link");
        symlink(outside.path(), &link).unwrap();
        let broker = PathBroker::new(vec![root.path().to_owned()]).unwrap();
        assert!(broker.resolve(&link.join("escape")).is_err());
        fs::remove_file(link).unwrap();
    }
}
