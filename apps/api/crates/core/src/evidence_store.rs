use crate::canonical_json::hex_lower;
use std::{
    collections::HashSet,
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, Read, Seek, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::file_pieces::FilePieces;

/// Largest object the private evidence store accepts, archives or restores.
pub const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;
const WRONG_OBJECT: &str = "evidence object exceeds its limit or has the wrong digest";
const TAR_BLOCK: usize = 512;
/// What is read at once to check a file that is not loaded whole.
const CHECK_BLOCK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    pub bytes: u64,
    pub objects: u64,
}

#[derive(Clone)]
pub struct EvidenceStore {
    root: PathBuf,
}

type RemovalError = Box<dyn std::error::Error + Send + Sync>;

/// Digests read at once from the list of objects that wait for removal.
const REMOVALS_PAGE: i64 = 1_000;

/// Lists objects for removal in the transaction that ends their use, so that a server stopped before
/// [`cleanup_unreferenced_blobs`], or one that cannot delete them now, removes them later.
pub async fn queue_removals(
    connection: &mut sqlx::PgConnection,
    digests: &[String],
) -> Result<(), sqlx::Error> {
    if digests.is_empty() {
        return Ok(());
    }
    sqlx::query("INSERT INTO evidence_object_removals (digest) SELECT DISTINCT unnest($1::text[])")
        .bind(digests)
        .execute(connection)
        .await?;
    Ok(())
}

/// Remove candidates only after the transaction removing their references commits. One that cannot be
/// checked or removed stays, and stays listed if [`queue_removals`] listed it.
pub async fn cleanup_unreferenced_blobs(
    pool: &sqlx::PgPool,
    store: Option<&EvidenceStore>,
    candidate_digests: &[String],
) {
    let Some(store) = store else {
        return;
    };
    let unique: std::collections::BTreeSet<&str> =
        candidate_digests.iter().map(String::as_str).collect();
    for digest in unique {
        if let Err(error) = remove_unreferenced(pool, store, digest).await {
            tracing::error!(%error, digest, "An evidence object could not be checked or removed");
        }
    }
}

/// Removes the listed objects that nothing uses any more, as after a restart in the middle of a
/// clean-up. The list can be older than the store, so each object is checked again.
/// One that cannot be removed now stays listed for the next call and does not stop the others.
pub async fn remove_queued_blobs(
    pool: &sqlx::PgPool,
    store: &EvidenceStore,
) -> Result<(), sqlx::Error> {
    let mut last = 0_i64;
    let mut kept = 0_u64;
    let mut first_failure = None;
    loop {
        let page: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, digest FROM evidence_object_removals WHERE id > $1 ORDER BY id LIMIT $2",
        )
        .bind(last)
        .bind(REMOVALS_PAGE)
        .fetch_all(pool)
        .await?;
        let Some((id, _)) = page.last() else {
            break;
        };
        last = *id;
        for (_, digest) in page {
            if let Err(error) = remove_unreferenced(pool, store, &digest).await {
                kept += 1;
                first_failure.get_or_insert((digest, error));
            }
        }
    }
    if let Some((digest, error)) = first_failure {
        tracing::error!(%error, digest, kept, "Evidence files of deleted records could not be removed");
    }
    Ok(())
}

/// Removes one object unless a live record of any workspace uses it, and takes it off the list of
/// removals either way. It runs in a task of its own: a dropped request would release the lock while
/// the file is still being deleted, and an upload of the same bytes could lose its file.
async fn remove_unreferenced(
    pool: &sqlx::PgPool,
    store: &EvidenceStore,
    digest: &str,
) -> Result<(), RemovalError> {
    let (pool, store, digest) = (pool.clone(), store.clone(), digest.to_owned());
    tokio::spawn(async move { remove_under_lock(&pool, &store, &digest).await }).await?
}

/// The lock waits for every upload of the same bytes to commit or roll back.
async fn remove_under_lock(
    pool: &sqlx::PgPool,
    store: &EvidenceStore,
    digest: &str,
) -> Result<(), RemovalError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))")
        .bind(digest)
        .execute(&mut *tx)
        .await?;
    // Read before the check: a removal listed after it must not be struck off by it.
    let listed: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM evidence_object_removals WHERE digest = $1")
            .bind(digest)
            .fetch_all(&mut *tx)
            .await?;
    let referenced: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM live_evidence_objects WHERE digest = $1)")
            .bind(digest)
            .fetch_one(&mut *tx)
            .await?;
    if !referenced {
        store.remove(digest).await?;
    }
    sqlx::query("DELETE FROM evidence_object_removals WHERE id = ANY($1)")
        .bind(&listed)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

impl EvidenceStore {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        private_directory(&root)?;
        let store = Self { root };
        let _ = store.objects()?;
        Ok(store)
    }

    /// Opens the store at `root`, first creating the directory and any missing parents
    /// owner-only.
    pub fn create(root: PathBuf) -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)?;
        Self::open(root)
    }

    pub async fn write(&self, bytes: Vec<u8>) -> io::Result<String> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(invalid("evidence object exceeds 8 MiB"));
        }
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.write_object(&bytes))
            .await
            .map_err(io::Error::other)?
    }

    pub async fn read(&self, digest: &str) -> io::Result<Vec<u8>> {
        validate_digest(digest)?;
        let store = self.clone();
        let digest = digest.to_owned();
        tokio::task::spawn_blocking(move || {
            let objects = store.required_objects()?;
            read_object(&objects, &digest)
        })
        .await
        .map_err(io::Error::other)?
    }

    /// The object, checked against its digest and ready to be sent in pieces, so that only a piece
    /// at a time is in memory. It reads on from the file that was checked, also when the object is
    /// removed in the meantime.
    pub async fn pieces(&self, digest: &str) -> io::Result<FilePieces> {
        validate_digest(digest)?;
        let store = self.clone();
        let digest = digest.to_owned();
        tokio::task::spawn_blocking(move || {
            let objects = store.required_objects()?;
            checked_object(&objects, &digest)
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Deletes one object. The caller must have checked that nothing references it. A missing
    /// object is not an error.
    pub async fn remove(&self, digest: &str) -> io::Result<()> {
        validate_digest(digest)?;
        let store = self.clone();
        let digest = digest.to_owned();
        tokio::task::spawn_blocking(move || {
            let objects = store.required_objects()?;
            match fs::remove_file(objects.join(digest)) {
                Ok(()) => sync_directory(&objects),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Verifies that the evidence directory exists as a private directory and accepts writes,
    /// removing its temporary probe file before returning.
    pub async fn check_ready(&self) -> io::Result<()> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || check_directory_ready(&root))
            .await
            .map_err(io::Error::other)?
    }

    /// Measures the number of stored objects and their total byte size on disk.
    pub async fn stats(&self) -> io::Result<StoreStats> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.measure_objects())
            .await
            .map_err(io::Error::other)?
    }

    fn measure_objects(&self) -> io::Result<StoreStats> {
        private_directory(&self.root)?;
        let Some(objects) = self.objects()? else {
            return Ok(StoreStats::default());
        };
        let mut stats = StoreStats::default();
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_file() {
                stats.objects = stats.objects.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(metadata.len());
            }
        }
        Ok(stats)
    }

    pub async fn verify_references(&self, digests: Vec<String>) -> io::Result<()> {
        self.referenced_bytes(digests).await.map(|_| ())
    }

    /// Sum validated metadata without opening any evidence content.
    pub async fn referenced_bytes(&self, digests: Vec<String>) -> io::Result<i64> {
        if digests.is_empty() {
            return Ok(0);
        }
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let objects = store.required_objects()?;
            let mut bytes = 0i64;
            for digest in digests {
                validate_digest(&digest)?;
                let size = object_metadata(&objects.join(digest))?.len();
                bytes = bytes.saturating_add(i64::try_from(size).map_err(io::Error::other)?);
            }
            Ok(bytes)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub fn archive(&self, writer: impl Write) -> io::Result<()> {
        let mut archive = tar::Builder::new(writer);
        if let Some(objects) = self.objects()? {
            for entry in fs::read_dir(&objects)? {
                let name = entry?.file_name();
                if name.as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                let digest = name
                    .to_str()
                    .ok_or_else(|| invalid("invalid evidence object name"))?;
                validate_digest(digest)?;
                let bytes = read_object(&objects, digest)?;
                let mut header = tar::Header::new_ustar();
                header.set_path(digest)?;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(bytes.len() as u64);
                header.set_mode(0o600);
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                header.set_cksum();
                archive.append(&header, bytes.as_slice())?;
            }
        }
        archive.into_inner()?.flush()
    }

    pub fn restore(&self, reader: impl Read, digest: &str) -> io::Result<()> {
        validate_digest(digest)?;
        if let Some(objects) = self.objects()?
            && fs::read_dir(&objects)?.next().transpose()?.is_some()
        {
            verify_archive_against_objects(reader, digest, &objects)?;
            // An earlier restore may have stopped after publishing the directory.
            sync_directory(&objects)?;
            return sync_directory(&self.root);
        }

        let work = tempfile::Builder::new()
            .prefix(".evidence-restore-")
            .tempdir_in(&self.root)?;
        let stage = work.path().join("objects");
        DirBuilder::new().mode(0o700).create(&stage)?;

        scan_archive(reader, digest, |object, bytes| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(stage.join(object))?;
            file.write_all(bytes)?;
            file.sync_all()
        })?;
        sync_directory(&stage)?;

        let target = self.root.join("objects");
        let _ = self.objects()?;
        match fs::rename(&stage, &target) {
            Ok(()) => sync_directory(&self.root),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                private_directory(&target)?;
                verify_existing(&target, &stage)?;
                sync_directory(&target)?;
                sync_directory(&self.root)
            }
            Err(error) => Err(error),
        }
    }

    fn objects(&self) -> io::Result<Option<PathBuf>> {
        let objects = self.root.join("objects");
        match private_directory(&objects) {
            Ok(()) => Ok(Some(objects)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn required_objects(&self) -> io::Result<PathBuf> {
        self.objects()?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "evidence object directory is missing",
            )
        })
    }

    fn write_object(&self, bytes: &[u8]) -> io::Result<String> {
        let digest = sha256(bytes);
        let objects = self.root.join("objects");
        match DirBuilder::new().mode(0o700).create(&objects) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                private_directory(&objects)?;
            }
            Err(error) => return Err(error),
        }
        sync_directory(&self.root)?;

        match read_object(&objects, &digest) {
            Ok(_) => {
                sync_directory(&objects)?;
                return Ok(digest);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let mut staged = tempfile::Builder::new()
            .prefix(".evidence-write-")
            .tempfile_in(&objects)?;
        staged.write_all(bytes)?;
        staged.as_file().sync_all()?;
        match staged.persist_noclobber(objects.join(&digest)) {
            Ok(_) => {}
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                read_object(&objects, &digest)?;
            }
            Err(error) => return Err(error.error),
        }
        sync_directory(&objects)?;
        Ok(digest)
    }
}

fn check_directory_ready(root: &Path) -> io::Result<()> {
    let store = EvidenceStore::open(root.to_path_buf())?;
    probe_writable_directory(&store.root)?;
    if let Some(objects) = store.objects()? {
        probe_writable_directory(&objects)?;
    }
    Ok(())
}

fn probe_writable_directory(path: &Path) -> io::Result<()> {
    require_owner_writable(path)?;
    let probe = tempfile::Builder::new()
        .prefix(".health-probe-")
        .tempfile_in(path)?;
    probe.close()
}

fn require_owner_writable(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.permissions().mode() & 0o200 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "evidence directory is not writable",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn validate_digest(digest: &str) -> io::Result<()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("invalid evidence digest"));
    }
    Ok(())
}

pub fn sha256(bytes: &[u8]) -> String {
    crate::canonical_json::sha256_hex(bytes)
}

fn is_private(metadata: &Metadata) -> bool {
    metadata.permissions().mode() & 0o077 == 0
}

fn private_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || !is_private(&metadata) {
        return Err(invalid("evidence directory must be private"));
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn object_metadata(path: &Path) -> io::Result<Metadata> {
    let entry = fs::symlink_metadata(path)?;
    if !entry.is_file() || !is_private(&entry) {
        return Err(invalid("evidence object must be a private regular file"));
    }
    if entry.len() > MAX_OBJECT_BYTES as u64 {
        return Err(invalid("evidence object exceeds 8 MiB"));
    }
    Ok(entry)
}

fn open_object(objects: &Path, digest: &str) -> io::Result<File> {
    let path = objects.join(digest);
    let entry = object_metadata(&path)?;
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || !is_private(&opened)
        || entry.dev() != opened.dev()
        || entry.ino() != opened.ino()
    {
        return Err(invalid("evidence object changed during open"));
    }
    Ok(file)
}

fn checked_object(objects: &Path, digest: &str) -> io::Result<FilePieces> {
    let mut file = open_object(objects, digest)?;
    let mut hash = Sha256::new();
    let mut block = vec![0; CHECK_BLOCK];
    let mut size = 0;
    loop {
        let read = match file.read(&mut block) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        size += read;
        if size > MAX_OBJECT_BYTES {
            break;
        }
        hash.update(&block[..read]);
    }
    if size > MAX_OBJECT_BYTES || hex_lower(hash.finalize()) != digest {
        return Err(invalid(WRONG_OBJECT));
    }
    file.rewind()?;
    Ok(FilePieces::new(file, size as u64))
}

fn read_object(objects: &Path, digest: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_object(objects, digest)?
        .take(MAX_OBJECT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_OBJECT_BYTES || sha256(&bytes) != digest {
        return Err(invalid(WRONG_OBJECT));
    }
    Ok(bytes)
}

fn scan_archive(
    reader: impl Read,
    digest: &str,
    mut on_object: impl FnMut(&str, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    struct ArchiveReader<R> {
        source: R,
        hash: Sha256,
    }

    impl<R: Read> Read for ArchiveReader<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let n = self.source.read(buffer)?;
            self.hash.update(&buffer[..n]);
            Ok(n)
        }
    }

    let mut reader = ArchiveReader {
        source: reader,
        hash: Sha256::new(),
    };
    let mut block = [0_u8; TAR_BLOCK];
    loop {
        reader.read_exact(&mut block)?;
        if block.iter().all(|byte| *byte == 0) {
            break;
        }
        let header = tar::Header::from_byte_slice(&block);
        // The checksum treats the eight checksum-field bytes as spaces.
        let checksum: u32 = block[..148]
            .iter()
            .chain(&block[156..])
            .map(|byte| u32::from(*byte))
            .sum::<u32>()
            + 8 * u32::from(b' ');
        if header.cksum()? != checksum || !header.entry_type().is_file() {
            return Err(invalid(
                "evidence archive member must be a valid regular file",
            ));
        }
        let path = header.path_bytes();
        let object = std::str::from_utf8(&path).map_err(|_| invalid("invalid archive path"))?;
        validate_digest(object)?;
        let size = header.size()?;
        if size > MAX_OBJECT_BYTES as u64 {
            return Err(invalid("evidence object exceeds 8 MiB"));
        }
        let size = size as usize;
        let mut bytes = vec![0; size];
        reader.read_exact(&mut bytes)?;
        if sha256(&bytes) != object {
            return Err(invalid("archive object digest does not match its name"));
        }
        on_object(object, &bytes)?;

        let padding = (TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK;
        reader.read_exact(&mut block[..padding])?;
        if block[..padding].iter().any(|byte| *byte != 0) {
            return Err(invalid("invalid evidence archive padding"));
        }
    }

    reader.read_exact(&mut block)?;
    if block.iter().any(|byte| *byte != 0) || reader.read(&mut block[..1])? != 0 {
        return Err(invalid("invalid evidence archive terminator"));
    }
    if hex_lower(reader.hash.finalize()) != digest {
        return Err(invalid("evidence archive digest does not match"));
    }
    Ok(())
}

fn verify_archive_against_objects(
    reader: impl Read,
    digest: &str,
    objects: &Path,
) -> io::Result<()> {
    let mut seen = HashSet::new();
    scan_archive(reader, digest, |object, _| {
        if !seen.insert(object.to_owned()) {
            return Err(invalid("duplicate evidence archive member"));
        }
        read_object(objects, object)?;
        Ok(())
    })?;

    for item in fs::read_dir(objects)? {
        let name = item?.file_name();
        if !name.to_str().is_some_and(|name| seen.remove(name)) {
            return Err(invalid("existing evidence does not match archive"));
        }
    }
    if !seen.is_empty() {
        return Err(invalid("existing evidence does not match archive"));
    }
    Ok(())
}

fn verify_existing(target: &Path, stage: &Path) -> io::Result<()> {
    let mut existing = 0;
    for item in fs::read_dir(target)? {
        let name = item?.file_name();
        let digest = name
            .to_str()
            .ok_or_else(|| invalid("existing evidence does not match archive"))?;
        validate_digest(digest)?;
        if !stage.join(digest).try_exists()? {
            return Err(invalid("existing evidence does not match archive"));
        }
        read_object(target, digest)?;
        existing += 1;
    }
    let staged = fs::read_dir(stage)?.try_fold(0, |count, entry| entry.map(|_| count + 1))?;
    if existing != staged {
        return Err(invalid("existing evidence does not match archive"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, EvidenceStore) {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(root.path().to_owned()).unwrap();
        (root, store)
    }

    fn object_archive(
        name: &str,
        bytes: &[u8],
        entry_type: tar::EntryType,
        repeats: usize,
    ) -> Vec<u8> {
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_path(name).unwrap();
        header.set_entry_type(entry_type);
        header.set_mode(0o600);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        for _ in 0..repeats {
            archive.append(&header, bytes).unwrap();
        }
        archive.into_inner().unwrap()
    }

    #[test]
    fn create_makes_the_directory_and_the_parents_it_creates_owner_only() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("open-compliance");
        let directory = parent.join("evidence");
        EvidenceStore::create(directory.clone()).unwrap();
        for created in [&parent, &directory] {
            assert_eq!(
                fs::metadata(created).unwrap().permissions().mode() & 0o777,
                0o700,
                "{created:?}"
            );
        }
        EvidenceStore::create(directory.clone()).unwrap();

        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(EvidenceStore::create(directory).is_err());
    }

    #[tokio::test]
    async fn writes_are_immutable_bounded_and_safe_to_repeat_concurrently() {
        let (_root, store) = store();
        let bytes = b"private capture bytes";
        let (first, second) =
            tokio::join!(store.write(bytes.to_vec()), store.write(bytes.to_vec()));
        let digest = first.unwrap();
        assert_eq!(digest, sha256(bytes));
        assert_eq!(second.unwrap(), digest);
        assert_eq!(store.read(&digest).await.unwrap(), bytes);
        assert!(store.read(&digest.to_ascii_uppercase()).await.is_err());
        assert!(store.write(vec![0; MAX_OBJECT_BYTES + 1]).await.is_err());

        // Sent in pieces, a file arrives whole, also when it is removed on the way.
        let long: Vec<u8> = (0..100_000_u32).flat_map(u32::to_le_bytes).collect();
        let sent = store.write(long.clone()).await.unwrap();
        let body = store
            .pieces(&sent)
            .await
            .unwrap()
            .body(b"added".as_slice(), ());
        store.remove(&sent).await.unwrap();
        let arrived = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(arrived, [long.as_slice(), b"added"].concat());
        assert!(store.pieces(&sent).await.is_err());

        let path = store.root.join("objects").join(&digest);
        assert!(is_private(&fs::metadata(&path).unwrap()));
        fs::write(&path, b"corrupted").unwrap();
        assert!(store.read(&digest).await.is_err());
        assert!(store.pieces(&digest).await.is_err());
        assert!(store.write(bytes.to_vec()).await.is_err());
        assert_eq!(fs::read(path).unwrap(), b"corrupted");
    }

    #[tokio::test]
    async fn restore_is_atomic_for_empty_stores_and_does_not_overwrite_existing_objects() {
        let (_source_root, source) = store();
        let (_target_root, target) = store();
        let mut empty = Vec::new();
        source.archive(&mut empty).unwrap();
        target.restore(empty.as_slice(), &sha256(&empty)).unwrap();

        let bytes = b"restored evidence";
        let object = source.write(bytes.to_vec()).await.unwrap();
        fs::write(
            source.root.join("objects/.evidence-write-unpublished"),
            b"not published",
        )
        .unwrap();
        let mut archive = Vec::new();
        source.archive(&mut archive).unwrap();
        let digest = sha256(&archive);
        target.restore(archive.as_slice(), &digest).unwrap();
        assert_eq!(target.read(&object).await.unwrap(), bytes);
        assert_eq!(
            fs::read_dir(target.root.join("objects")).unwrap().count(),
            1
        );

        let path = target.root.join("objects").join(&object);
        let inode = fs::metadata(&path).unwrap().ino();
        target.restore(archive.as_slice(), &digest).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);

        let additional = target.write(b"new evidence".to_vec()).await.unwrap();
        assert!(target.restore(archive.as_slice(), &digest).is_err());
        assert_eq!(target.read(&additional).await.unwrap(), b"new evidence");
        assert_eq!(fs::metadata(path).unwrap().ino(), inode);
    }

    #[tokio::test]
    async fn removing_an_object_deletes_only_that_object_and_tolerates_a_missing_one() {
        let (_root, store) = store();
        let kept = store.write(b"kept evidence".to_vec()).await.unwrap();
        let removed = store.write(b"removed evidence".to_vec()).await.unwrap();
        store.remove(&removed).await.unwrap();
        assert!(store.read(&removed).await.is_err());
        assert_eq!(store.read(&kept).await.unwrap(), b"kept evidence");
        store.remove(&removed).await.unwrap();
        assert!(store.remove("not-a-digest").await.is_err());
    }

    #[tokio::test]
    async fn startup_checks_reference_metadata_without_reading_object_contents() {
        let (_root, store) = store();
        let expected = sha256(b"capture");
        assert!(store.verify_references(Vec::new()).await.is_ok());
        assert!(
            store
                .verify_references(vec![expected.clone()])
                .await
                .is_err()
        );

        assert_eq!(store.write(b"capture".to_vec()).await.unwrap(), expected);
        let objects = store.root.join("objects");
        let path = objects.join(&expected);
        assert!(
            store
                .verify_references(vec![expected.clone()])
                .await
                .is_ok()
        );
        assert!(
            store
                .verify_references(vec![expected.to_ascii_uppercase()])
                .await
                .is_err()
        );
        let symlink = sha256(b"symlink");
        std::os::unix::fs::symlink(&path, objects.join(&symlink)).unwrap();
        assert!(store.verify_references(vec![symlink]).await.is_err());

        fs::write(&path, b"corrupt").unwrap();
        assert!(
            store
                .verify_references(vec![expected.clone()])
                .await
                .is_ok()
        );
        assert!(store.read(&expected).await.is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            store
                .verify_references(vec![expected.clone()])
                .await
                .is_err()
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(MAX_OBJECT_BYTES as u64 + 1)
            .unwrap();
        assert!(store.verify_references(vec![expected]).await.is_err());
    }

    #[test]
    fn populated_restore_retry_streams_without_writing_and_checks_exact_membership() {
        struct NoStaging<'a> {
            archive: &'a [u8],
            root: &'a Path,
        }

        impl Read for NoStaging<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                for entry in fs::read_dir(self.root)? {
                    assert_eq!(entry?.file_name(), "objects");
                }
                self.archive.read(bytes)
            }
        }

        let (_root, target) = store();
        let bytes = b"capture";
        let digest = sha256(bytes);
        let archive = object_archive(&digest, bytes, tar::EntryType::Regular, 1);
        let archive_digest = sha256(&archive);
        target.restore(archive.as_slice(), &archive_digest).unwrap();
        fs::set_permissions(&target.root, fs::Permissions::from_mode(0o500)).unwrap();
        let modified = fs::metadata(&target.root).unwrap().modified().unwrap();
        let retry = NoStaging {
            archive: &archive,
            root: &target.root,
        };
        target.restore(retry, &archive_digest).unwrap();
        assert_eq!(
            fs::metadata(&target.root).unwrap().modified().unwrap(),
            modified
        );

        let duplicate = object_archive(&digest, bytes, tar::EntryType::Regular, 2);
        assert!(
            target
                .restore(duplicate.as_slice(), &sha256(&duplicate))
                .is_err()
        );
        let empty = tar::Builder::new(Vec::new()).into_inner().unwrap();
        assert!(target.restore(empty.as_slice(), &sha256(&empty)).is_err());
        let missing = object_archive(&sha256(b"other"), b"other", tar::EntryType::Regular, 1);
        assert!(
            target
                .restore(missing.as_slice(), &sha256(&missing))
                .is_err()
        );
        fs::write(target.root.join("objects").join(digest), b"corrupt").unwrap();
        assert!(target.restore(archive.as_slice(), &archive_digest).is_err());
        fs::set_permissions(&target.root, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn restore_checks_both_digests_and_rejects_non_object_members_and_duplicates() {
        let (_root, target) = store();
        let bytes = b"evidence";
        let object = sha256(bytes);
        let valid = object_archive(&object, bytes, tar::EntryType::Regular, 1);
        assert!(
            target
                .restore(valid.as_slice(), &sha256(b"wrong archive"))
                .is_err()
        );

        let mut tampered = valid.clone();
        tampered[TAR_BLOCK] ^= 1;
        let mut trailing = valid.clone();
        trailing.push(0);
        let mut traversal = valid.clone();
        let mut header = tar::Header::from_byte_slice(&traversal[..TAR_BLOCK]).clone();
        header.as_mut_bytes()[..100].fill(0);
        let path = format!("../{object}");
        header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        header.set_cksum();
        traversal[..TAR_BLOCK].copy_from_slice(header.as_bytes());
        for bad in [
            tampered,
            trailing,
            traversal,
            object_archive(&object, bytes, tar::EntryType::Regular, 2),
            object_archive(&object, b"", tar::EntryType::Symlink, 1),
            object_archive(&object, b"", tar::EntryType::Link, 1),
        ] {
            assert!(target.restore(bad.as_slice(), &sha256(&bad)).is_err());
            assert!(!target.root.join("objects").exists());
        }
    }

    fn has_health_probe(dir: &Path) -> bool {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".health-probe-")
            })
    }

    #[tokio::test]
    async fn check_ready_verifies_write_access_in_root_and_objects_without_leaving_probes() {
        let (_root, store) = store();
        store.check_ready().await.unwrap();
        assert!(!has_health_probe(&store.root));

        let digest = store.write(b"evidence".to_vec()).await.unwrap();
        let objects = store.root.join("objects");
        store.check_ready().await.unwrap();
        assert!(!has_health_probe(&store.root));
        assert!(!has_health_probe(&objects));
        let stats = store.stats().await.unwrap();
        assert_eq!(stats.bytes, 8);
        assert_eq!(stats.objects, 1);
        assert_eq!(store.read(&digest).await.unwrap(), b"evidence");

        // Unwritable objects/ (0500) must fail readiness even while root remains writable (0700).
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o500)).unwrap();
        let unwritable = store.check_ready().await;
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            unwritable.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        // Non-private objects/ (0755) must also fail readiness.
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o755)).unwrap();
        let non_private = store.check_ready().await;
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(non_private.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
