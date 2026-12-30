//! rag — 本地向量知识库（面向红队/蓝队，零 token 成本、离线可用）。
//!
//! 设计要点（为什么这样做）：
//!   * **不调 embedding API**：向量用本地哈希嵌入（CJK 二元组 + ASCII 词项 → FNV-1a → 384 维，
//!     L2 归一化）。不消耗 token，也不把情报发给第三方；离线内网环境同样可用。
//!   * **语料内置 + 可扩展**：默认语料用 `include_str!` 编译进二进制（红队/蓝队/共享三组），
//!     同时读取 `<data>/kb/**/*.md`（以及配置的 kb_dir）里的用户文件，用户可自行增改。
//!   * **索引落盘**：`<data>/kb_index.json` 存块 + 向量 + 语料 hash；hash 一致直接复用，
//!     不一致自动重建（避免每次启动重算）。
//!   * **检索有界**：top-k + 最低相似度阈值 + 单块字符上限，喂给提示词的知识片段是严格有界的，
//!     这是「RAG 不变成新的 token 黑洞」的关键。

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::RagConfig;

/// 向量维度（固定，索引与查询必须一致）。
pub const DIMS: usize = 384;

/// 单块最大字符数（切块时超过就再分）。
pub const MAX_CHUNK_CHARS: usize = 420;

/// 内置语料：(domain, 来源, 内容)。按红队 / 蓝队 / 共享分组，覆盖方法论、证据标准与防幻觉规则。
pub const EMBEDDED_DOCS: &[(&str, &str, &str)] = &[
    ("red", "red/recon-and-scan.md", include_str!("../kb/red/recon-and-scan.md")),
    ("red", "red/web-testing.md", include_str!("../kb/red/web-testing.md")),
    ("red", "red/verification-and-evidence.md", include_str!("../kb/red/verification-and-evidence.md")),
    ("red", "red/report-discipline.md", include_str!("../kb/red/report-discipline.md")),
    ("blue", "blue/triage.md", include_str!("../kb/blue/triage.md")),
    ("blue", "blue/containment.md", include_str!("../kb/blue/containment.md")),
    ("blue", "blue/forensics.md", include_str!("../kb/blue/forensics.md")),
    ("blue", "blue/detection.md", include_str!("../kb/blue/detection.md")),
    ("blue", "blue/recovery.md", include_str!("../kb/blue/recovery.md")),
    ("shared", "shared/authorization-and-scope.md", include_str!("../kb/shared/authorization-and-scope.md")),
    ("shared", "shared/anti-hallucination.md", include_str!("../kb/shared/anti-hallucination.md")),
    ("shared", "shared/evidence-and-confidence.md", include_str!("../kb/shared/evidence-and-confidence.md")),
    ("shared", "shared/agent-capabilities.md", include_str!("../kb/shared/agent-capabilities.md")),
];

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Chunk {
    pub id: String,
    pub domain: String,
    pub source: String,
    pub title: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Hit {
    /// 提示词里的引用编号（K1..Kk）
    pub label: String,
    pub chunk_id: String,
    pub domain: String,
    pub title: String,
    pub text: String,
    pub score: f32,
}

#[derive(Serialize, Deserialize)]
struct KbIndex {
    dims: usize,
    corpus_hash: String,
    chunks: Vec<Chunk>,
    vectors: Vec<Vec<f32>>,
}

pub struct KnowledgeBase {
    pub chunks: Vec<Chunk>,
    pub vectors: Vec<Vec<f32>>,
    pub dims: usize,
    pub corpus_hash: String,
    pub from_cache: bool,
    pub status: String,
}

// ------------------------------------------------------------------ 分词与嵌入

fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x3040..=0x30FF | 0xAC00..=0xD7AF)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 分词：ASCII 词项（小写，保留 `-`/`_`/`.` 连接的标识符）+ CJK 单字与二元组。
/// 中英混排的安全文本用「词项 + 中文二元组」召回率明显好于只按空格切词。
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_cjk: Option<char> = None;
    for ch in text.to_lowercase().chars() {
        let ascii_tok = ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.';
        if ascii_tok {
            cur.push(ch);
            prev_cjk = None;
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if is_cjk(ch) {
            if let Some(p) = prev_cjk {
                let mut bi = String::new();
                bi.push(p);
                bi.push(ch);
                out.push(bi);
            }
            let mut single = String::new();
            single.push(ch);
            out.push(single);
            prev_cjk = Some(ch);
        } else {
            prev_cjk = None;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// 本地哈希嵌入：每个词项 FNV-1a 散列到某一维并带符号累加，最后 L2 归一化。
pub fn embed(text: &str) -> Vec<f32> {
    let mut v = vec![0f32; DIMS];
    for tok in tokenize(text) {
        let h = fnv1a(tok.as_bytes());
        let idx = (h % DIMS as u64) as usize;
        let sign = if (h >> 63) & 1 == 1 { -1.0 } else { 1.0 };
        v[idx] += sign;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in v.iter_mut() {
            *x /= norm;
        }
    }
    v
}

/// 归一化向量的点积即余弦相似度。维度不一致时返回 0（安全降级）。
pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return 0.0;
    }
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

// ------------------------------------------------------------------ 切块

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else if c.is_whitespace() || c == '/' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "doc".into()
    } else {
        trimmed.chars().take(48).collect()
    }
}

/// 把一段正文按长度切成不超过 MAX_CHUNK_CHARS 的几块（优先在换行/句号处断开）。
fn split_long(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_CHUNK_CHARS {
        return vec![text.trim().to_string()];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let end = (start + MAX_CHUNK_CHARS).min(chars.len());
        let mut cut = end;
        if end < chars.len() {
            // 在窗口内往回找断点，尽量不切在句中
            for i in (start + MAX_CHUNK_CHARS / 2..end).rev() {
                if matches!(chars[i], '\n' | '。' | '；' | '.' | ';') {
                    cut = i + 1;
                    break;
                }
            }
        }
        let piece: String = chars[start..cut].iter().collect();
        let piece = piece.trim();
        if !piece.is_empty() {
            out.push(piece.to_string());
        }
        start = cut;
    }
    out
}

/// 按 markdown `## ` 小节切块；每块带 domain + 文档标题 + 小节标题。
pub fn chunk_markdown(domain: &str, source: &str, content: &str) -> Vec<Chunk> {
    let doc_title = content
        .lines()
        .find(|l| l.trim_start().starts_with("# "))
        .map(|l| l.trim_start().trim_start_matches("# ").trim().to_string())
        .unwrap_or_else(|| source.to_string());
    let stem = slug(
        Path::new(source)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| source.to_string())
            .as_str(),
    );

    let mut sections: Vec<(String, String)> = Vec::new();
    let mut cur_head = String::new();
    let mut cur_body = String::new();
    for line in content.lines() {
        let t = line.trim_start();
        if t.starts_with("## ") {
            if !cur_body.trim().is_empty() {
                sections.push((cur_head.clone(), cur_body.trim().to_string()));
            }
            cur_head = t.trim_start_matches("## ").trim().to_string();
            cur_body.clear();
        } else if t.starts_with("# ") {
            continue; // 文档标题行不进正文
        } else {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    if !cur_body.trim().is_empty() {
        sections.push((cur_head.clone(), cur_body.trim().to_string()));
    }

    let mut out = Vec::new();
    let mut seq = 0usize;
    for (head, body) in sections {
        let title = if head.is_empty() {
            doc_title.clone()
        } else {
            format!("{} · {}", doc_title, head)
        };
        let full = if head.is_empty() { body } else { format!("{}\n{}", head, body) };
        for piece in split_long(&full) {
            seq += 1;
            out.push(Chunk {
                id: format!("{}-{}-{}", domain, stem, seq),
                domain: domain.to_string(),
                source: source.to_string(),
                title: title.clone(),
                text: piece,
            });
        }
    }
    out
}

// ------------------------------------------------------------------ 语料收集

fn infer_domain(path: &Path) -> String {
    let s = path.to_string_lossy().to_lowercase();
    if s.contains("blue") || s.contains("蓝") {
        "blue".into()
    } else if s.contains("red") || s.contains("红") {
        "red".into()
    } else {
        "shared".into()
    }
}

fn collect_user_docs(dir: &Path, out: &mut Vec<(String, String, String)>) {
    if !dir.is_dir() {
        return;
    }
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, String, String)>, depth: usize) {
        if depth > 3 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.path());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                walk(&p, base, out, depth + 1);
            } else if p.extension().map(|x| x.eq_ignore_ascii_case("md")).unwrap_or(false) {
                if let Ok(text) = fs::read_to_string(&p) {
                    if text.trim().is_empty() {
                        continue;
                    }
                    let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                    let domain = infer_domain(&p);
                    out.push((domain, format!("user/{}", rel), text));
                }
            }
        }
    }
    walk(dir, dir, out, 0);
}

fn corpus_hash(chunks: &[Chunk]) -> String {
    let mut s = String::new();
    for c in chunks {
        s.push_str(&c.id);
        s.push('|');
        s.push_str(&c.title);
        s.push('|');
        s.push_str(&c.text);
        s.push('\n');
    }
    crate::scope::sha256_hex(s.as_bytes())
}

impl KnowledgeBase {
    /// 从语料构建（不落盘）。`extra_docs` 追加在用户语料之后。
    pub fn build(embedded: &[(&str, &str, &str)], extra_docs: &[(String, String, String)]) -> Self {
        let mut chunks = Vec::new();
        for (domain, source, content) in embedded {
            chunks.extend(chunk_markdown(domain, source, content));
        }
        for (domain, source, content) in extra_docs {
            chunks.extend(chunk_markdown(domain, source, content));
        }
        let hash = corpus_hash(&chunks);
        let vectors: Vec<Vec<f32>> = chunks
            .iter()
            .map(|c| embed(&format!("{} {} {}", c.domain, c.title, c.text)))
            .collect();
        KnowledgeBase {
            chunks,
            vectors,
            dims: DIMS,
            corpus_hash: hash,
            from_cache: false,
            status: String::new(),
        }
    }

    /// 加载内置 + 用户语料，优先读 `<data_dir>/kb_index.json` 缓存。
    pub fn load_with(cfg: &RagConfig, data_dir: &Path, extra_kb_dirs: &[PathBuf]) -> Self {
        let mut extra: Vec<(String, String, String)> = Vec::new();
        let mut dirs: Vec<PathBuf> = Vec::new();
        if !cfg.kb_dir.trim().is_empty() {
            let p = PathBuf::from(cfg.kb_dir.trim());
            if p.is_absolute() {
                dirs.push(p);
            } else {
                dirs.push(data_dir.join(p));
            }
        }
        dirs.push(data_dir.join("kb"));
        dirs.extend(extra_kb_dirs.iter().cloned());
        for d in &dirs {
            collect_user_docs(d, &mut extra);
        }

        // 用 hash 判断缓存是否可用：先构建 chunks（很快），hash 一致才复用向量
        let mut probe = Vec::new();
        for (domain, source, content) in EMBEDDED_DOCS {
            probe.extend(chunk_markdown(domain, source, content));
        }
        for (domain, source, content) in &extra {
            probe.extend(chunk_markdown(domain, source, content));
        }
        let hash = corpus_hash(&probe);

        let index_path = data_dir.join("kb_index.json");
        if let Ok(text) = fs::read_to_string(&index_path) {
            if let Ok(idx) = serde_json::from_str::<KbIndex>(&text) {
                if idx.corpus_hash == hash && idx.dims == DIMS && idx.chunks.len() == idx.vectors.len() {
                    let n = idx.chunks.len();
                    let hs: String = hash.chars().take(8).collect();
                    return KnowledgeBase {
                        chunks: idx.chunks,
                        vectors: idx.vectors,
                        dims: DIMS,
                        corpus_hash: hash,
                        from_cache: true,
                        status: format!("已加载向量索引缓存（{} 块，语料 hash {}…）", n, hs),
                    };
                }
            }
        }

        let kb = KnowledgeBase::build(EMBEDDED_DOCS, &extra);
        // 落盘（向量保留 4 位小数，体积可控）
        let idx = KbIndex {
            dims: kb.dims,
            corpus_hash: kb.corpus_hash.clone(),
            chunks: kb.chunks.clone(),
            vectors: kb
                .vectors
                .iter()
                .map(|v| v.iter().map(|x| (*x * 10000.0).round() / 10000.0).collect())
                .collect(),
        };
        if let Some(parent) = index_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&index_path, serde_json::to_string(&idx).unwrap_or_default());
        KnowledgeBase {
            status: format!("已重建向量索引（{} 块，语料 hash {}…）", kb.chunks.len(), &kb.corpus_hash[..8.min(kb.corpus_hash.len())]),
            ..kb
        }
    }

    pub fn load(cfg: &RagConfig) -> Self {
        let exe_kb = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("kb")))
            .into_iter()
            .collect::<Vec<_>>();
        Self::load_with(cfg, &crate::util::data_dir(), &exe_kb)
    }

    /// 删除缓存后重建（UI 的「重建索引」按钮用）。
    pub fn rebuild(cfg: &RagConfig) -> Self {
        let _ = fs::remove_file(crate::util::data_dir().join("kb_index.json"));
        Self::load(cfg)
    }

    pub fn stats(&self) -> (usize, usize, usize, usize) {
        let red = self.chunks.iter().filter(|c| c.domain == "red").count();
        let blue = self.chunks.iter().filter(|c| c.domain == "blue").count();
        let shared = self.chunks.iter().filter(|c| c.domain == "shared").count();
        (self.chunks.len(), red, blue, shared)
    }

    /// 向量检索：余弦相似度 top-k，带阈值；返回带 K 编号的命中片段（label 依次为 K1..Kk）。
    pub fn search(&self, query: &str, k: usize, min_score: f32, max_chars: usize) -> Vec<Hit> {
        if query.trim().is_empty() || k == 0 {
            return Vec::new();
        }
        let qv = embed(query);
        let mut scored: Vec<(usize, f32)> = self
            .vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, cosine(&qv, v)))
            .filter(|(_, s)| *s >= min_score)
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(k);
        scored
            .into_iter()
            .enumerate()
            .map(|(n, (i, score))| {
                let c = &self.chunks[i];
                Hit {
                    label: format!("K{}", n + 1),
                    chunk_id: c.id.clone(),
                    domain: c.domain.clone(),
                    title: c.title.clone(),
                    text: crate::llm::truncate_middle(&c.text.replace('\n', " "), max_chars.max(40)),
                    score,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("oakridge-rag-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn tokenize_cjk_and_ascii() {
        let t = tokenize("SQL 注入 —— CreateRemoteThread 检测");
        assert!(t.contains(&"sql".to_string()));
        assert!(t.contains(&"注入".to_string()));
        assert!(t.contains(&"入".to_string()));
        assert!(t.contains(&"createremotethread".to_string()));
        assert!(t.contains(&"检测".to_string()));
        // 中文二元组应存在（注/入 相邻）
        assert!(t.iter().any(|x| x == "注入"));
    }

    #[test]
    fn embed_is_deterministic_and_normalized() {
        let a = embed("端口扫描与指纹识别");
        let b = embed("端口扫描与指纹识别");
        assert_eq!(a, b);
        assert_eq!(a.len(), DIMS);
        let norm: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-4, "norm={norm}");
        let z = embed("");
        assert!(z.iter().all(|x| *x == 0.0));
        // 相似文本相似度高于不相似文本
        let q = embed("端口扫描 服务指纹");
        let near = embed("端口扫描的分层：先确认存活，再做服务版本与指纹探测");
        let far = embed("蓝队恢复顺序：验证备份可用性，从快照恢复主机");
        assert!(cosine(&q, &near) > cosine(&q, &far));
    }

    #[test]
    fn chunking_splits_sections_and_bounds_length() {
        let md = "# 文档\n\n## 小节一\n内容一。\n\n## 小节二\n".to_string()
            + &"长文本测试句。".repeat(120);
        let chunks = chunk_markdown("red", "red/test.md", &md);
        assert!(chunks.len() >= 3, "长小节应被切块: {}", chunks.len());
        assert!(chunks.iter().all(|c| c.text.chars().count() <= MAX_CHUNK_CHARS));
        assert!(chunks.iter().all(|c| c.domain == "red"));
        assert!(chunks[0].title.contains("文档"));
        assert!(chunks[0].title.contains("小节一"));
        assert!(chunks.iter().any(|c| c.title.contains("小节二")));
        // id 唯一
        let mut ids: Vec<&str> = chunks.iter().map(|c| c.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), chunks.len());
    }

    #[test]
    fn default_corpus_covers_red_blue_and_shared() {
        let kb = KnowledgeBase::build(EMBEDDED_DOCS, &[]);
        let (total, red, blue, shared) = kb.stats();
        assert!(total >= 40, "total={total}");
        assert!(red >= 10, "red={red}");
        assert!(blue >= 10, "blue={blue}");
        assert!(shared >= 8, "shared={shared}");
        assert!(kb.chunks.iter().any(|c| c.title.contains("防幻觉") || c.text.contains("防幻觉")));
        assert!(kb.chunks.iter().any(|c| c.text.contains("TTL")));
        assert!(kb.chunks.iter().any(|c| c.text.contains("active_scan")));
        assert!(kb.chunks.iter().any(|c| c.text.contains("contain_block")));
    }

    #[test]
    fn search_returns_red_and_blue_knowledge() {
        let kb = KnowledgeBase::build(EMBEDDED_DOCS, &[]);

        let red_hits = kb.search("验证 SQL 注入 漏洞 证据等级 误报 版本号 CVE", 3, 0.05, 240);
        assert!(!red_hits.is_empty());
        assert_eq!(red_hits[0].label, "K1");
        assert!(
            red_hits.iter().any(|h| h.domain == "red" && (h.text.contains("证据") || h.text.contains("注入"))),
            "red hits: {:?}",
            red_hits.iter().map(|h| (&h.domain, &h.title)).collect::<Vec<_>>()
        );
        assert!(red_hits.iter().all(|h| h.text.chars().count() <= 240));

        let blue_hits = kb.search("蓝队 封禁 IP TTL 回滚 隔离 主机 处置", 3, 0.05, 240);
        assert!(!blue_hits.is_empty());
        assert!(
            blue_hits.iter().any(|h| h.domain == "blue" && (h.text.contains("TTL") || h.text.contains("封禁") || h.text.contains("隔离"))),
            "blue hits: {:?}",
            blue_hits.iter().map(|h| (&h.domain, &h.title)).collect::<Vec<_>>()
        );

        let hall_hits = kb.search("幻觉 引用不存在的编号 编造", 3, 0.05, 240);
        assert!(hall_hits.iter().any(|h| h.text.contains("引用") || h.text.contains("幻觉")));

        // 无关查询（阈值以上也可能有噪声，但 top-k 必须被 k 限制）
        let k1 = kb.search("端口", 1, 0.0, 200);
        assert!(k1.len() <= 1);
        // 空查询
        assert!(kb.search("   ", 3, 0.0, 200).is_empty());
        // 阈值极高 → 无命中
        assert!(kb.search("端口扫描", 3, 0.9999, 200).is_empty());
    }

    #[test]
    fn index_cache_roundtrip_and_invalidation() {
        let dir = temp_dir("cache");
        let cfg = RagConfig { enabled: true, top_k: 3, max_snippet_chars: 240, min_score: 0.05, kb_dir: String::new() };
        let kb1 = KnowledgeBase::load_with(&cfg, &dir, &[]);
        assert!(!kb1.from_cache, "首次应重建索引: {}", kb1.status);
        assert!(dir.join("kb_index.json").exists());

        let kb2 = KnowledgeBase::load_with(&cfg, &dir, &[]);
        assert!(kb2.from_cache, "第二次应命中缓存: {}", kb2.status);
        assert_eq!(kb1.chunks.len(), kb2.chunks.len());
        assert_eq!(kb1.corpus_hash, kb2.corpus_hash);

        // 用户新增一个文件 → 语料 hash 变化 → 缓存失效并重建
        let kbdir = dir.join("kb");
        fs::create_dir_all(kbdir.join("blue")).unwrap();
        fs::write(kbdir.join("blue").join("custom.md"), "# 自定义\n\n## 自定义规则\n蓝队自定义条目：保留 72 小时日志。\n").unwrap();
        let kb3 = KnowledgeBase::load_with(&cfg, &dir, &[]);
        assert!(!kb3.from_cache, "语料变化应重建");
        assert_ne!(kb1.corpus_hash, kb3.corpus_hash);
        assert!(kb3.chunks.iter().any(|c| c.text.contains("保留 72 小时日志")));
        assert!(kb3.chunks.iter().any(|c| c.domain == "blue" && c.source.contains("custom.md")));

        let kb4 = KnowledgeBase::load_with(&cfg, &dir, &[]);
        assert!(kb4.from_cache);
        let _ = fs::remove_dir_all(&dir);
    }
}
