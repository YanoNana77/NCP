//! Content-addressed blob storage for large attachments (design §5.3, §9).
//!
//! Blobs are written to `blobs/sha256/ab/cd...` using the pattern "write tmp →
//! fsync → rename" so a crash never leaves a partial blob. The DB `blobs`
//! table tracks size, refcount and storage time for GC.

use std::path::Path;

use rusqlite::params;

use ncp_types::error::NcpResult;
use ncp_types::id::Id32;

use super::db::Store;

/// Store a blob by content hash. Idempotent: re-storing the same content is a
/// no-op except for bumping the refcount.
pub fn put_blob(store: &Store, hash: &Id32, data: &[u8]) -> NcpResult<()> {
    // Always record in the DB.
    store.with_conn(|conn| {
        conn.execute(
            "INSERT INTO blobs(sha256, size, stored_at, refs)
             VALUES(?1,?2,?3,1)
             ON CONFLICT(sha256) DO UPDATE SET refs = refs + 1",
            params![
                hash.to_vec(),
                data.len() as i64,
                Store::now_secs(),
            ],
        )?;
        Ok(())
    })?;

    if let Some(dir) = &store.blob_dir {
        write_blob_file(dir, hash, data)?;
    }
    Ok(())
}

/// Read a blob by content hash.
pub fn get_blob(store: &Store, hash: &Id32) -> NcpResult<Option<Vec<u8>>> {
    if let Some(dir) = &store.blob_dir {
        let path = blob_path(dir, hash);
        if path.exists() {
            let data = std::fs::read(&path)?;
            return Ok(Some(data));
        }
    }
    // In-memory stores keep blobs in the events table, not here; return None.
    Ok(None)
}

/// Remove a blob reference; when refs hit 0 the file is deleted.
pub fn remove_blob_ref(store: &Store, hash: &Id32) -> NcpResult<()> {
    let deleted = store.with_conn(|conn| {
        let n = conn.execute(
            "UPDATE blobs SET refs = refs - 1 WHERE sha256 = ?1",
            params![hash.to_vec()],
        )?;
        // Return whether the row now has refs = 0.
        let refs: i64 = conn
            .query_row(
                "SELECT refs FROM blobs WHERE sha256 = ?1",
                params![hash.to_vec()],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok((n > 0, refs <= 0))
    })?;
    if deleted.1 {
        if let Some(dir) = &store.blob_dir {
            let path = blob_path(dir, hash);
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(())
}

/// GC unreferenced blobs (refs = 0) older than `stale_secs`.
pub fn gc_blobs(store: &Store, now: i64, stale_secs: i64) -> NcpResult<usize> {
    let dir = store.blob_dir.clone();
    let removed = store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT sha256 FROM blobs WHERE refs <= 0 AND stored_at < ?1",
        )?;
        let rows = stmt.query_map(params![now - stale_secs], |r| {
            let b: Vec<u8> = r.get(0)?;
            Ok(Id32::new(crate::events::to_array32_pub(&b)))
        })?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        // Delete rows.
        let mut del = conn.prepare("DELETE FROM blobs WHERE sha256 = ?1")?;
        let mut count = 0;
        for id in &ids {
            let n = del.execute(params![id.to_vec()])?;
            count += n;
        }
        Ok((count, ids))
    })?;
    if let Some(dir) = dir {
        for id in &removed.1 {
            let path = blob_path(&dir, id);
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(removed.0)
}

/// Compute the on-disk path for a blob: `blobs/sha256/ab/cd...hex`.
fn blob_path(dir: &Path, hash: &Id32) -> std::path::PathBuf {
    let hex = hash.to_hex();
    let sub = &hex[..2];
    let rest = &hex[2..];
    dir.join("sha256").join(sub).join(rest)
}

/// Write a blob atomically: tmp → fsync → rename.
fn write_blob_file(dir: &Path, hash: &Id32, data: &[u8]) -> NcpResult<()> {
    let path = blob_path(dir, hash);
    if path.exists() {
        return Ok(()); // already present; content-addressed so identical
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dir
        .join("tmp")
        .join(format!("{}.tmp", hash.to_hex()));
    if let Some(parent) = tmp.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&tmp, data)?;
    // fsync the file.
    let mut f = std::fs::File::open(&tmp)?;
    f.sync_all()?;
    drop(f);
    // fsync the directory.
    if let Ok(dirf) = std::fs::File::open(dir) {
        let _ = dirf.sync_all();
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_roundtrip_on_disk() {
        let dir = std::env::temp_dir().join(format!("ncp-blob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dbpath = dir.join("db.sqlite");
        let store = Store::open(&dbpath).unwrap();
        let hash = Id32::sha256(b"attachment-bytes");
        super::put_blob(&store, &hash, b"attachment-bytes").unwrap();
        let got = get_blob(&store, &hash).unwrap().unwrap();
        assert_eq!(got, b"attachment-bytes");
        // Idempotent re-put bumps refs but keeps content.
        super::put_blob(&store, &hash, b"attachment-bytes").unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
