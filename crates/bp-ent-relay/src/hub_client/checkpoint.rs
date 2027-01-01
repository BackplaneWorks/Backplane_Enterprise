//! Guest workspace snapshots. No hub credentials or home directory are included.
//! A revision is an immutable, length-delimited tree followed by a SHA-256
//! checksum. Only regular files and directories are supported. Fail the save
//! instead of silently omitting unsupported entries.
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::Duration,
};

pub(crate) const ROOT: &str = "/var/lib/backplane/workspace";
const LIMIT: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 16_384;
const MAGIC: &[u8] = b"BPWS1\0";

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Upload {
    pub manifest_rev: i64,
    pub url: String,
}

fn client(url: &str) -> Result<reqwest::Client> {
    let endpoint = url::Url::parse(url)?;
    let host = endpoint.host_str().context("missing storage host")?;
    let valid = endpoint.scheme() == "https"
        && endpoint.port().is_none()
        && host.contains(".s3.")
        && host.ends_with(".amazonaws.com");
    #[cfg(test)]
    let valid = valid || (endpoint.scheme() == "http" && host == "127.0.0.1");
    ensure!(valid, "invalid workspace storage endpoint");
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(24))
        .build()?)
}

// Use open directory handles throughout so a renamed parent or symlink cannot
// redirect an archive read or restore write outside the workspace.
#[cfg(target_os = "linux")]
mod tree {
    use super::*;
    use rustix::fs::{mkdirat, openat, Mode, OFlags, CWD};
    use std::os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
    };

    const DIR: OFlags = OFlags::DIRECTORY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::RDONLY);
    fn root(path: &Path) -> Result<File> {
        Ok(openat(CWD, path, DIR, Mode::empty())?.into())
    }

    fn visit(dir: &File, prefix: &str, out: &mut Vec<u8>, count: &mut usize) -> Result<()> {
        let mut names = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
            .take(MAX_ENTRIES + 1)
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        ensure!(names.len() <= MAX_ENTRIES - *count);
        names.sort();
        for name in names {
            *count += 1;
            let name = name.to_str().context("non-UTF8 workspace name")?;
            let path = format!("{prefix}{name}");
            ensure!(*count <= MAX_ENTRIES && path.len() <= 4096 && path.split('/').count() <= 64);
            let file = File::from(openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )?);
            let meta = file.metadata()?;
            ensure!(
                meta.is_dir() || (meta.is_file() && meta.nlink() == 1),
                "unsupported workspace entry"
            );
            let size = if meta.is_dir() { 0 } else { meta.len() };
            ensure!(
                size <= LIMIT as u64 && out.len() + path.len() + 11 + size as usize + 32 <= LIMIT
            );
            out.extend_from_slice(&(path.len() as u16).to_be_bytes());
            out.extend_from_slice(path.as_bytes());
            out.push(if meta.is_dir() {
                0
            } else if meta.mode() & 0o100 != 0 {
                2
            } else {
                1
            });
            out.extend_from_slice(&size.to_be_bytes());
            if meta.is_dir() {
                visit(&file, &format!("{path}/"), out, count)?;
            } else {
                ensure!((&file).take(size + 1).read_to_end(out)? as u64 == size);
                ensure!(
                    file.metadata()?.modified()? == meta.modified()?,
                    "file changed during save"
                );
            }
        }
        Ok(())
    }

    pub(super) fn pack(path: &Path, rev: i64) -> Result<Vec<u8>> {
        let dir = root(path)?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&rev.to_be_bytes());
        visit(&dir, "", &mut out, &mut 0)?;
        out.extend_from_slice(&Sha256::digest(&out));
        Ok(out)
    }

    pub(super) fn unpack(path: &Path, rev: i64, data: &[u8]) -> Result<()> {
        ensure!(data.len() >= MAGIC.len() + 8 + 32 && data.len() <= LIMIT);
        let (body, hash) = data.split_at(data.len() - 32);
        ensure!(&Sha256::digest(body)[..] == hash);
        let mut input = body.strip_prefix(MAGIC).context("unknown snapshot")?;
        ensure!(input.starts_with(&rev.to_be_bytes()));
        input = &input[8..];
        let mut entries = Vec::new();
        while !input.is_empty() {
            let mut len = [0; 2];
            input.read_exact(&mut len)?;
            let n = u16::from_be_bytes(len) as usize;
            ensure!(n <= 4096 && input.len() >= n + 9 && entries.len() < MAX_ENTRIES);
            let name = std::str::from_utf8(&input[..n])?;
            ensure!(
                name.split('/').count() <= 64
                    && name
                        .split('/')
                        .all(|s| !matches!(s, "" | "." | "..") && !s.contains('\0'))
            );
            let kind = input[n];
            let size = usize::try_from(u64::from_be_bytes(input[n + 1..n + 9].try_into()?))?;
            input = &input[n + 9..];
            ensure!(kind <= 2 && (kind != 0 || size == 0) && input.len() >= size);
            entries.push((name, kind, &input[..size]));
            input = &input[size..];
        }
        let root = root(path)?;
        // A retained disk may already contain the checkpoint. Never replace
        // divergent files, including edits made after a failed save.
        let current = pack(path, rev)?;
        if current == data {
            return Ok(());
        }
        ensure!(
            current.len() == MAGIC.len() + 8 + 32,
            "workspace has local changes"
        );
        for (name, kind, bytes) in entries {
            let mut dir = root.try_clone()?;
            let mut parts = name.split('/');
            let leaf = parts.next_back().context("missing filename")?;
            for part in parts {
                dir = openat(&dir, part, DIR, Mode::empty())?.into();
            }
            if kind == 0 {
                mkdirat(&dir, leaf, Mode::RWXU)?;
            } else {
                let mut file = File::from(openat(
                    &dir,
                    leaf,
                    OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW,
                    Mode::RUSR | Mode::WUSR,
                )?);
                file.write_all(bytes)?;
                if kind == 2 {
                    file.set_permissions(fs::Permissions::from_mode(0o700))?;
                }
                file.sync_all()?;
            }
            dir.sync_all()?;
        }
        ensure!(pack(path, rev)? == data, "restored tree differs");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) async fn save(root: &Path, upload: Upload) -> Result<i64> {
    let rev = upload.manifest_rev;
    ensure!(rev > 0);
    let http = client(&upload.url)?;
    let path = root.to_owned();
    let bytes = tokio::task::spawn_blocking(move || tree::pack(&path, rev)).await??;
    let uploaded = Sha256::digest(&bytes);
    let reply = http
        .put(upload.url)
        .header("if-none-match", "*")
        .body(bytes)
        .send()
        .await?;
    ensure!(reply.status().is_success(), "checkpoint upload failed");
    // Do not tell the control plane to stop a guest if a writer changed
    // the workspace during the upload.
    let path = root.to_owned();
    let current = tokio::task::spawn_blocking(move || tree::pack(&path, rev)).await??;
    ensure!(
        Sha256::digest(current) == uploaded,
        "workspace changed during upload"
    );
    Ok(rev)
}

#[cfg(target_os = "linux")]
pub(crate) async fn restore(
    root: &Path,
    url: &str,
    rev: i64,
    generation: i64,
    marker: &Path,
) -> Result<()> {
    let mut response = client(url)?.get(url).send().await?;
    ensure!(response.status() == reqwest::StatusCode::OK);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(bytes.len() + chunk.len() <= LIMIT, "oversize snapshot");
        bytes.extend_from_slice(&chunk);
    }
    let path = root.to_owned();
    tokio::task::spawn_blocking(move || tree::unpack(&path, rev, &bytes)).await??;
    let temp = marker.with_extension(uuid::Uuid::new_v4().to_string());
    let mut file = tokio::fs::File::create_new(&temp).await?;
    let json = serde_json::json!({"generation": generation, "manifestRev": rev});
    tokio::io::AsyncWriteExt::write_all(&mut file, json.to_string().as_bytes()).await?;
    file.sync_all().await?;
    tokio::fs::rename(temp, marker).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Bytes,
        http::{HeaderMap, StatusCode},
        routing::put,
        Router,
    };
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn checkpoint_round_trip_verifies_storage_before_publishing_marker() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("workspace-{}", uuid::Uuid::new_v4()));
        let source = dir.join("source");
        let target = dir.join("target");
        let marker = dir.join("hydrated.json");
        fs::create_dir_all(source.join("a/empty"))?;
        fs::create_dir(&target)?;
        fs::write(source.join("a/data"), [0, 255, 17])?;
        let object = Arc::new(Mutex::new(Vec::new()));
        let (put_object, get_object) = (object.clone(), object.clone());
        let app = Router::new().route(
            "/snapshots/42.bpws",
            put(move |headers: HeaderMap, bytes: Bytes| async move {
                assert_eq!(headers["if-none-match"], "*");
                let mut stored = put_object.lock().unwrap();
                if !stored.is_empty() {
                    return StatusCode::PRECONDITION_FAILED;
                }
                *stored = bytes.to_vec();
                StatusCode::OK
            })
            .get(move || async move { get_object.lock().unwrap().clone() }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/snapshots/42.bpws", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let upload = || Upload {
            manifest_rev: 42,
            url: url.clone(),
        };
        use super::super::{HubAgent, HubAgentConfig, Msg};
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let cfg = HubAgentConfig {
            token_file: dir.join("unused"),
        };
        let mut agent = HubAgent::new(Some(Arc::new(cfg)), "http://127.0.0.1:1", tx);
        agent.workspace = source.clone();
        let id = uuid::Uuid::new_v4();
        let frame = Msg::HttpReq {
            id,
            method: "CHECKPOINT".into(),
            path: "/workspace/checkpoint".into(),
            headers: vec![],
            last: true,
            body: serde_json::to_vec(&upload())?,
        }
        .encode()
        .unwrap();
        agent.on_frame(&frame).await;
        let reply = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await?
            .unwrap();
        let Some(Msg::HttpRep {
            id: response_id,
            status: 200,
            body,
            last: true,
            ..
        }) = Msg::decode(&reply.payload)
        else {
            anyhow::bail!("checkpoint frame failed")
        };
        assert_eq!(id, response_id);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body)?["manifestRev"],
            42
        );
        assert!(save(&source, upload()).await.is_err());
        assert!(restore(&target, &url, 43, 3, &marker).await.is_err());
        object.lock().unwrap()[0] ^= 1;
        assert!(restore(&target, &url, 42, 3, &marker).await.is_err());
        assert!(!marker.exists() && fs::read_dir(&target)?.next().is_none());
        object.lock().unwrap()[0] ^= 1;
        restore(&target, &url, 42, 3, &marker).await?;
        assert_eq!(fs::read(target.join("a/data"))?, [0, 255, 17]);
        assert!(target.join("a/empty").is_dir());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&marker)?)?,
            serde_json::json!({"generation":3,"manifestRev":42})
        );
        restore(&target, &url, 42, 4, &marker).await?;
        fs::write(target.join("a/data"), "local edits")?;
        assert!(restore(&target, &url, 42, 5, &marker).await.is_err());
        assert_eq!(fs::read(target.join("a/data"))?, b"local edits");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&marker)?)?["generation"],
            4
        );
        server.abort();
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn checkpoint_rejects_links_and_out_of_tree_entries() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("workspace-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("workspace"))?;
        let root = dir.join("workspace");
        std::os::unix::fs::symlink(&dir, root.join("parent"))?;
        assert!(tree::pack(&root, 7).is_err());
        fs::remove_file(root.join("parent"))?;
        let mut bytes = tree::pack(&root, 7)?;
        bytes.truncate(bytes.len() - 32);
        bytes.extend_from_slice(&[0, 4]);
        bytes.extend_from_slice(b"../x");
        bytes.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        assert!(tree::unpack(&root, 7, &bytes).is_err());
        assert!(!dir.join("x").exists());
        assert!(!super::super::method_allowed("CHECKPOINT"));
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
