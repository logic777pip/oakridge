use std::fs;
use std::path::PathBuf;

/// 便携目录：优先 OAKRIDGE_HOME，其次可执行文件所在目录（可写时），最后当前目录。
pub fn home_dir() -> PathBuf {
    if let Ok(v) = std::env::var("OAKRIDGE_HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if fs::create_dir_all(dir.join("data")).is_ok() {
                return dir.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn data_dir() -> PathBuf {
    home_dir().join("data")
}

/// 把配置里的相对路径解析为相对 home_dir() 的绝对路径（绝对路径原样返回）。
pub fn home_path(p: &str) -> PathBuf {
    let t = p.trim();
    let pb = PathBuf::from(t);
    if pb.is_absolute() {
        pb
    } else {
        home_dir().join(pb)
    }
}

pub fn ensure_dirs() -> std::io::Result<()> {
    let d = data_dir();
    fs::create_dir_all(&d)?;
    fs::create_dir_all(d.join("scopes"))?;
    fs::create_dir_all(d.join("plans"))?;
    Ok(())
}

pub fn now_iso() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 判断 URL 的主机是否为本机回环地址（127.0.0.0/8、::1、localhost）。
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_lowercase();
    if h == "localhost" || h == "::1" {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub fn host_of_url(s: &str) -> String {
    let t = s.trim();
    let rest = if let Some(pos) = t.find("://") {
        &t[pos + 3..]
    } else {
        t
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    if let Some(stripped) = hostport.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return stripped[..end].to_lowercase();
        }
    }
    hostport.split(':').next().unwrap_or("").to_lowercase()
}
