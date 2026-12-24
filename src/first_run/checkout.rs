use anyhow::Result;
use std::path::Path;

/// Open the exact non-bare checkout without searching enclosing directories.
pub(crate) fn open_exact(path: &Path) -> Result<git2::Repository> {
    use anyhow::{ensure, Context};
    crate::git_repository::configure_libgit2_repository_extensions()?;
    let repository = git2::Repository::open_ext(
        path,
        git2::RepositoryOpenFlags::NO_SEARCH,
        std::iter::empty::<&std::ffi::OsStr>(),
    )
    .with_context(|| format!("{} is not the top level of a Git checkout", path.display()))?;
    let workdir = repository
        .workdir()
        .with_context(|| format!("{} is a bare repository; select a checkout", path.display()))?;
    ensure!(
        workdir.canonicalize()? == path.canonicalize()?,
        "{} is not the top level of its Git checkout",
        path.display()
    );
    Ok(repository)
}

/// Bind the checkout and the exact Git metadata directories resolved by
/// libgit2. Use the same format as the WSL selection probe. Device numbers
/// can change across WSL boots even when the mount and files are unchanged.
#[cfg(unix)]
pub(crate) fn identity(repository: &git2::Repository) -> Result<String> {
    use anyhow::Context;
    use std::{fs, os::unix::fs::MetadataExt};

    let workdir = repository
        .workdir()
        .context("checkout must have a worktree")?;
    let gitdir = repository.path().canonicalize()?;
    let common = repository.commondir().canonicalize()?;
    let top_inode = fs::metadata(workdir)?.ino();
    let entry_inode = fs::symlink_metadata(workdir.join(".git"))?.ino();
    let git_inode = fs::metadata(&gitdir)?.ino();
    let common_inode = fs::metadata(&common)?.ino();
    let mut paths = gitdir.as_os_str().as_encoded_bytes().to_vec();
    paths.push(0);
    paths.extend_from_slice(common.as_os_str().as_encoded_bytes());
    let digest = crate::artifacts::state_auth::sha256_hex(&paths);
    Ok(format!(
        "inode-v2:{top_inode}:{entry_inode}:{git_inode}:{common_inode}:{digest}"
    ))
}

#[cfg(not(unix))]
pub(crate) fn identity(_repository: &git2::Repository) -> Result<String> {
    anyhow::bail!("checkout identity requires a Linux or macOS backend")
}
