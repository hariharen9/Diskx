//! Ecosystem & AI-model storage fingerprinting (`diskx apps` / `diskx caches`).
//!
//! Strictly read-only. Detects known AI/ML model caches, developer toolchains,
//! package stores, containers/WSL2/VM virtual disks, browser caches, game
//! libraries, and OS system footprints directly from DiskX's in-memory
//! `ScanResult` (zero extra `stat()` calls).
//!
//! Every finding includes:
//! - `category`: `ai_ml` | `dev_toolchain` | `containers_vms` | `browsers` | `games` | `system` | `trash`
//! - `risk`: `regenerable` | `review` | `system_critical`
//! - `reason`: human-readable explanation
//! - `suggested_command`: safe, native ecosystem command (advisory only; never executed)

use crate::format::{self, Palette, human_count, human_size, pct};
use crate::model::*;
use crate::util::extension_of;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct AppFinding {
    pub idx: u32,
    pub ecosystem: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub risk: &'static str,
    pub is_dir: bool,
    pub path: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub files: u64,
    pub reason: &'static str,
    pub suggested_command: &'static str,
}

#[derive(Clone, Debug)]
pub struct CategoryTotal {
    pub category: &'static str,
    pub count: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct AppsReport {
    pub target: String,
    pub engine: String,
    pub findings: Vec<AppFinding>,
    pub categories: Vec<CategoryTotal>,
    pub total_logical_bytes: u64,
    pub total_allocated_bytes: u64,
    pub regenerable_bytes: u64,
    pub review_bytes: u64,
    pub system_critical_bytes: u64,
    pub warnings: Vec<String>,
}

struct MatchSpec {
    ecosystem: &'static str,
    label: &'static str,
    category: &'static str,
    risk: &'static str,
    reason: &'static str,
    suggested_command: &'static str,
}

fn norm_path(s: &str) -> String {
    s.to_lowercase().replace('\\', "/")
}

/// Build a lowercased, root-anchored path from target + relative path so
/// ecosystem rules work regardless of whether the user scanned `/`, `~`, or a
/// specific `~/Library/...` subfolder.
fn full_path_l(target_l: &str, path_l: &str) -> String {
    let t = target_l.trim_matches('/');
    let p = path_l.trim_matches('/');
    if t.is_empty() {
        format!("/{}", p)
    } else if p.is_empty() {
        format!("/{}", t)
    } else {
        format!("/{}/{}", t, p)
    }
}

fn dir_has_child(res: &ScanResult, dir_idx: u32, child_name_lower: &str) -> bool {
    let mut c = res.entries[dir_idx as usize].first_child;
    while c != NONE {
        if res.name(c).eq_ignore_ascii_case(child_name_lower) {
            return true;
        }
        c = res.entries[c as usize].next_sibling;
    }
    false
}

fn entry_depth(res: &ScanResult, mut idx: u32) -> usize {
    let mut d = 0usize;
    let mut guard = 0usize;
    while idx != 0 && idx != NONE && guard < 4096 {
        guard += 1;
        d += 1;
        idx = res.entries[idx as usize].parent;
    }
    d
}

fn under_claimed(res: &ScanResult, idx: u32, claimed: &HashSet<u32>) -> bool {
    let mut cur = res.entries[idx as usize].parent;
    let mut guard = 0usize;
    while cur != NONE && guard < 4096 {
        guard += 1;
        if claimed.contains(&cur) {
            return true;
        }
        cur = res.entries[cur as usize].parent;
    }
    false
}

fn match_dir(
    res: &ScanResult,
    idx: u32,
    name_l: &str,
    path_l: &str,
    full_l: &str,
) -> Option<MatchSpec> {
    // --- AI / ML model stores & caches ---
    if name_l == "huggingface" && (path_l.contains(".cache/huggingface") || path_l == "huggingface")
    {
        return Some(MatchSpec {
            ecosystem: "huggingface",
            label: "HuggingFace cache / models",
            category: "ai_ml",
            risk: "review",
            reason: "cached HuggingFace model weights, tokenizers, and datasets",
            suggested_command: "huggingface-cli scan-cache",
        });
    }
    if name_l == ".ollama"
        || path_l.ends_with(".ollama/models")
        || path_l.ends_with("ollama/models")
    {
        return Some(MatchSpec {
            ecosystem: "ollama",
            label: "Ollama models",
            category: "ai_ml",
            risk: "review",
            reason: "downloaded Ollama local LLM blobs",
            suggested_command: "ollama list",
        });
    }
    if name_l == ".lmstudio" || path_l.ends_with(".cache/lm-studio") {
        return Some(MatchSpec {
            ecosystem: "lmstudio",
            label: "LM Studio models / cache",
            category: "ai_ml",
            risk: "review",
            reason: "LM Studio local model weights and runtime files",
            suggested_command: "lms ls",
        });
    }
    if name_l == "torch" && path_l.contains(".cache/torch") {
        return Some(MatchSpec {
            ecosystem: "pytorch",
            label: "PyTorch cache",
            category: "ai_ml",
            risk: "regenerable",
            reason: "downloaded PyTorch hub checkpoints and extensions",
            suggested_command: "Review ~/.cache/torch/hub before removing",
        });
    }
    if (name_l == "uv" && path_l.contains("cache/uv"))
        || (name_l == "cache" && path_l.ends_with("uv/cache"))
    {
        return Some(MatchSpec {
            ecosystem: "uv",
            label: "uv package cache",
            category: "ai_ml",
            risk: "regenerable",
            reason: "cached Python wheels and source distributions managed by uv",
            suggested_command: "uv cache clean",
        });
    }
    if (name_l == "pip" && (path_l.contains("cache/pip") || path_l.contains("local/pip")))
        || (name_l == "cache" && path_l.ends_with("pip/cache"))
    {
        return Some(MatchSpec {
            ecosystem: "pip",
            label: "pip cache",
            category: "ai_ml",
            risk: "regenerable",
            reason: "cached Python wheel downloads from pip",
            suggested_command: "pip cache purge",
        });
    }

    // --- Containers & VMs ---
    if name_l == "docker"
        && (path_l.contains("appdata/local/docker") || path_l.ends_with(".docker"))
    {
        return Some(MatchSpec {
            ecosystem: "docker",
            label: "Docker Desktop data",
            category: "containers_vms",
            risk: "review",
            reason: "Docker images, containers, volumes, and build cache",
            suggested_command: "docker system df",
        });
    }
    if path_l.contains("packages/")
        && path_l.ends_with("/localstate")
        && (path_l.contains("ubuntu")
            || path_l.contains("debian")
            || path_l.contains("kali")
            || path_l.contains("wsl")
            || path_l.contains("canonical"))
    {
        return Some(MatchSpec {
            ecosystem: "wsl",
            label: "WSL2 distro storage",
            category: "containers_vms",
            risk: "review",
            reason: "WSL2 Linux distribution virtual disk (ext4.vhdx)",
            suggested_command: "wsl --list --verbose",
        });
    }

    // --- Dev toolchains & package managers ---
    if name_l == ".cargo" {
        return Some(MatchSpec {
            ecosystem: "cargo",
            label: "Cargo home / cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "Rust registry index, downloaded crates, and git checkouts",
            suggested_command: "cargo cache -a",
        });
    }
    if name_l == "target" {
        let parent = res.entries[idx as usize].parent;
        if parent != NONE && dir_has_child(res, parent, "cargo.toml") {
            return Some(MatchSpec {
                ecosystem: "cargo_target",
                label: "Rust target/ build output",
                category: "dev_toolchain",
                risk: "regenerable",
                reason: "compiled Rust artifacts inside a Cargo project",
                suggested_command: "cargo clean",
            });
        }
    }
    if name_l == "node_modules" {
        return Some(MatchSpec {
            ecosystem: "npm",
            label: "node_modules",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "installed JavaScript/Node.js packages (re-installable from lockfile)",
            suggested_command: "npm ci  (after review/removal)",
        });
    }
    if name_l == ".npm" || name_l == "npm-cache" {
        return Some(MatchSpec {
            ecosystem: "npm_cache",
            label: "npm cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached npm package tarballs",
            suggested_command: "npm cache clean --force",
        });
    }
    if name_l == ".pnpm-store" || (name_l == "store" && path_l.contains("pnpm/store")) {
        return Some(MatchSpec {
            ecosystem: "pnpm",
            label: "pnpm store",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "content-addressable pnpm package cache",
            suggested_command: "pnpm store prune",
        });
    }
    if name_l == ".yarn" && path_l.contains(".yarn") {
        return Some(MatchSpec {
            ecosystem: "yarn",
            label: "Yarn cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached Yarn packages",
            suggested_command: "yarn cache clean",
        });
    }
    if name_l == ".next" || name_l == ".nuxt" {
        return Some(MatchSpec {
            ecosystem: "js_build",
            label: "Next.js / Nuxt build cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "framework build output and incremental cache",
            suggested_command: "Safe to remove; rebuild with your dev/build command",
        });
    }
    if dir_has_child(res, idx, "pyvenv.cfg") || name_l == ".venv" || name_l == "venv" {
        return Some(MatchSpec {
            ecosystem: "python_venv",
            label: "Python virtualenv",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "isolated Python virtual environment",
            suggested_command: "Recreate with `python -m venv` or `uv sync`",
        });
    }
    if name_l == "__pycache__" || name_l == ".pytest_cache" || name_l == ".mypy_cache" {
        return Some(MatchSpec {
            ecosystem: "python_cache",
            label: "Python bytecode / tool cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "auto-generated Python bytecode or test/typecheck cache",
            suggested_command: "Safe to remove; regenerated automatically",
        });
    }
    if name_l == "go-build" || path_l.ends_with("go/pkg/mod") {
        return Some(MatchSpec {
            ecosystem: "go",
            label: "Go module / build cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached Go modules or compiled build cache",
            suggested_command: "go clean -modcache",
        });
    }
    if name_l == ".gradle" {
        return Some(MatchSpec {
            ecosystem: "gradle",
            label: "Gradle cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached Gradle dependencies and build daemons",
            suggested_command: "gradle --stop && review ~/.gradle/caches",
        });
    }
    if name_l == ".m2" {
        return Some(MatchSpec {
            ecosystem: "maven",
            label: "Maven repository cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached Maven JAR artifacts",
            suggested_command: "mvn dependency:purge-local-repository",
        });
    }
    if name_l == ".nuget" {
        return Some(MatchSpec {
            ecosystem: "nuget",
            label: "NuGet package cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached .NET NuGet packages",
            suggested_command: "dotnet nuget locals all --clear",
        });
    }
    if name_l == "deriveddata" && full_l.ends_with("/xcode/deriveddata") {
        return Some(MatchSpec {
            ecosystem: "xcode",
            label: "Xcode DerivedData",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "Xcode build intermediates and indexes",
            suggested_command: "Remove via Xcode Settings → Locations → Derived Data",
        });
    }
    if name_l == "avd" && path_l.contains(".android/avd") {
        return Some(MatchSpec {
            ecosystem: "android_avd",
            label: "Android Emulator AVDs",
            category: "dev_toolchain",
            risk: "review",
            reason: "Android virtual device disk images",
            suggested_command: "avdmanager list avd",
        });
    }

    // --- macOS ecosystems & developer caches ---
    if name_l == "homebrew"
        && (full_l.ends_with("/caches/homebrew") || full_l.ends_with("/.cache/homebrew"))
    {
        return Some(MatchSpec {
            ecosystem: "homebrew",
            label: "Homebrew cache / downloads",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "downloaded Homebrew bottles, formulae tarballs, and cache",
            suggested_command: "brew cleanup",
        });
    }
    if name_l == "com.apple.dt.xcode" && full_l.ends_with("/caches/com.apple.dt.xcode") {
        return Some(MatchSpec {
            ecosystem: "xcode_cache",
            label: "Xcode caches",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "Xcode compile caches, indexes, and downloads",
            suggested_command: "Clear caches after quitting Xcode (review ~/Library/Caches/com.apple.dt.Xcode)",
        });
    }
    if name_l == "archives" && full_l.ends_with("/xcode/archives") {
        return Some(MatchSpec {
            ecosystem: "xcode_archives",
            label: "Xcode Archives",
            category: "dev_toolchain",
            risk: "review",
            reason: "archived app builds, dSYMs, and Organizer archives",
            suggested_command: "Review in Xcode Organizer → Archives",
        });
    }
    if matches!(
        name_l,
        "ios devicesupport"
            | "watchos devicesupport"
            | "tvos devicesupport"
            | "visionos devicesupport"
    ) && full_l.contains("/xcode/")
    {
        return Some(MatchSpec {
            ecosystem: "xcode_device_support",
            label: "Xcode device symbols",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "copied device symbols and crash logs for connected Apple devices",
            suggested_command: "Review ~/Library/Developer/Xcode/*DeviceSupport (recreated on device connect)",
        });
    }
    if name_l == "coresimulator" && full_l.ends_with("/developer/coresimulator") {
        return Some(MatchSpec {
            ecosystem: "core_simulator",
            label: "CoreSimulator devices & runtimes",
            category: "dev_toolchain",
            risk: "review",
            reason: "iOS/watchOS/tvOS simulator device data and runtime images",
            suggested_command: "xcrun simctl delete unavailable",
        });
    }
    if name_l == "cocoapods"
        && (full_l.ends_with("/caches/cocoapods") || full_l.ends_with("/.cocoapods"))
    {
        return Some(MatchSpec {
            ecosystem: "cocoapods",
            label: "CocoaPods cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "cached CocoaPods specs and binary pod downloads",
            suggested_command: "pod cache clean --all",
        });
    }
    if name_l == "org.swift.swiftpm" && full_l.ends_with("/caches/org.swift.swiftpm") {
        return Some(MatchSpec {
            ecosystem: "swiftpm",
            label: "Swift Package Manager cache",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "downloaded Swift packages, repositories, and manifests",
            suggested_command: "swift package purge-cache",
        });
    }
    if name_l == "jetbrains" && full_l.ends_with("/caches/jetbrains") {
        return Some(MatchSpec {
            ecosystem: "jetbrains",
            label: "JetBrains IDE caches",
            category: "dev_toolchain",
            risk: "regenerable",
            reason: "IntelliJ/JetBrains IDE indexes, caches, and logs",
            suggested_command: "Use IDE → Invalidate Caches / Restart",
        });
    }

    // --- macOS containers, VMs, and Trash ---
    if full_l.ends_with("/containers/com.docker.docker")
        || full_l.ends_with("/group containers/group.com.docker")
    {
        return Some(MatchSpec {
            ecosystem: "docker",
            label: "Docker Desktop data",
            category: "containers_vms",
            risk: "review",
            reason: "Docker Desktop VM disk, images, containers, and volumes",
            suggested_command: "docker system df",
        });
    }
    if name_l.ends_with(".utm") {
        return Some(MatchSpec {
            ecosystem: "utm",
            label: "UTM virtual machine bundle",
            category: "containers_vms",
            risk: "review",
            reason: "UTM/QEMU virtual machine bundle and disk images",
            suggested_command: "Manage via the UTM app",
        });
    }
    if name_l.ends_with(".pvm") {
        return Some(MatchSpec {
            ecosystem: "parallels",
            label: "Parallels VM bundle",
            category: "containers_vms",
            risk: "review",
            reason: "Parallels Desktop virtual machine bundle and disk images",
            suggested_command: "Manage via Parallels Desktop",
        });
    }
    if name_l.ends_with(".vmwarevm") {
        return Some(MatchSpec {
            ecosystem: "vmware_fusion",
            label: "VMware Fusion VM bundle",
            category: "containers_vms",
            risk: "review",
            reason: "VMware Fusion virtual machine bundle and virtual disks",
            suggested_command: "Manage via VMware Fusion",
        });
    }
    if name_l == "virtualbox vms" && full_l.ends_with("/virtualbox vms") {
        return Some(MatchSpec {
            ecosystem: "virtualbox",
            label: "VirtualBox VMs",
            category: "containers_vms",
            risk: "review",
            reason: "VirtualBox virtual machine disks and snapshots",
            suggested_command: "vboxmanage list vms",
        });
    }
    if (name_l == ".trash" && full_l.ends_with("/.trash"))
        || (name_l == ".trashes" && full_l.ends_with("/.trashes"))
    {
        return Some(MatchSpec {
            ecosystem: "trash",
            label: "Trash (recoverable)",
            category: "trash",
            risk: "review",
            reason: "files moved to Trash by Finder or apps (recoverable until emptied)",
            suggested_command: "Review Finder Trash; empty via Finder → Empty Trash (irreversible)",
        });
    }

    // --- Browsers ---
    if matches!(name_l, "cache" | "code cache" | "gpucache" | "cache2")
        && (path_l.contains("google/chrome")
            || path_l.contains("microsoft/edge")
            || path_l.contains("bravesoftware")
            || path_l.contains("mozilla/firefox"))
    {
        return Some(MatchSpec {
            ecosystem: "browser_cache",
            label: "Browser cache",
            category: "browsers",
            risk: "regenerable",
            reason: "cached web pages, scripts, and GPU shaders",
            suggested_command: "Clear from browser Settings → Privacy → Clear browsing data",
        });
    }

    // --- Games ---
    if name_l == "steamapps" {
        return Some(MatchSpec {
            ecosystem: "steam",
            label: "Steam game library",
            category: "games",
            risk: "review",
            reason: "installed Steam games and workshop content",
            suggested_command: "Manage via Steam → Settings → Storage",
        });
    }

    // --- OS System ---
    if name_l == "windows.old" {
        return Some(MatchSpec {
            ecosystem: "windows_old",
            label: "Windows.old backup",
            category: "system",
            risk: "review",
            reason: "previous Windows installation kept for rollback",
            suggested_command: "Windows Settings → System → Storage → Temporary files",
        });
    }
    if name_l == "winsxs" && path_l.contains("windows/winsxs") {
        return Some(MatchSpec {
            ecosystem: "winsxs",
            label: "Windows Component Store",
            category: "system",
            risk: "system_critical",
            reason: "OS servicing and component store (never delete manually)",
            suggested_command: "Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore",
        });
    }
    if name_l == "download" && path_l.contains("softwaredistribution/download") {
        return Some(MatchSpec {
            ecosystem: "windows_update",
            label: "Windows Update download cache",
            category: "system",
            risk: "regenerable",
            reason: "downloaded Windows Update installer payloads",
            suggested_command: "Windows Settings → System → Storage → Temporary files",
        });
    }

    None
}

fn match_loose_file(name_l: &str, logical: u64, full_l: &str) -> Option<MatchSpec> {
    if matches!(name_l, "pagefile.sys" | "hiberfil.sys" | "swapfile.sys") {
        return Some(MatchSpec {
            ecosystem: "windows_paging",
            label: "Windows system paging / hibernate file",
            category: "system",
            risk: "system_critical",
            reason: "managed by Windows kernel (never delete manually)",
            suggested_command: "Manage via Windows System Properties / `powercfg /h off`",
        });
    }
    let ext = extension_of(name_l).unwrap_or_default();
    if name_l == "docker.raw"
        && (full_l.contains("/com.docker.")
            || full_l.contains("/group.com.docker/")
            || full_l.contains("/docker/desktop/"))
    {
        return Some(MatchSpec {
            ecosystem: "docker_vm",
            label: "Docker Desktop VM disk",
            category: "containers_vms",
            risk: "review",
            reason: "Docker Desktop Linux VM virtual disk (images, containers, volumes)",
            suggested_command: "docker system df",
        });
    }
    if matches!(
        ext.as_str(),
        "gguf" | "safetensors" | "ckpt" | "onnx" | "pth"
    ) && logical >= 100 * 1024 * 1024
    {
        return Some(MatchSpec {
            ecosystem: "ai_weight_file",
            label: "Standalone AI model weight",
            category: "ai_ml",
            risk: "review",
            reason: "large local ML/LLM weight file outside known cache directories",
            suggested_command: "Review whether this model is still in use",
        });
    }
    if matches!(ext.as_str(), "vhdx" | "vhd" | "vmdk" | "vdi" | "qcow2")
        && logical >= 50 * 1024 * 1024
    {
        return Some(MatchSpec {
            ecosystem: "vm_disk",
            label: "Virtual disk image",
            category: "containers_vms",
            risk: "review",
            reason: "VM or container virtual hard disk image",
            suggested_command: "Compact or remove via your VM/WSL tool",
        });
    }
    None
}

/// Fingerprint ecosystems, AI model stores, dev caches, virtual disks, and system files.
pub fn analyze_apps(res: &ScanResult, top: usize) -> AppsReport {
    let target_l = norm_path(&res.meta.target);
    let mut dir_candidates: Vec<(usize, u32, MatchSpec)> = Vec::new();
    for (i, e) in res.entries.iter().enumerate() {
        if i == 0 || !e.is_dir() || e.is_reparse() {
            continue;
        }
        let idx = i as u32;
        let name_l = res.name(idx).to_lowercase();
        let path_l = norm_path(&res.rel_path(idx));
        let full_l = full_path_l(&target_l, &path_l);
        if let Some(spec) = match_dir(res, idx, &name_l, &path_l, &full_l) {
            dir_candidates.push((entry_depth(res, idx), idx, spec));
        }
    }

    // Shallowest match wins so nested caches don't double-count.
    dir_candidates.sort_by_key(|(d, _, _)| *d);
    let mut claimed: HashSet<u32> = HashSet::new();
    let mut findings: Vec<AppFinding> = Vec::new();

    for (_, idx, spec) in dir_candidates {
        if under_claimed(res, idx, &claimed) {
            continue;
        }
        let e = &res.entries[idx as usize];
        if e.sub_logical == 0 {
            continue;
        }
        claimed.insert(idx);
        findings.push(AppFinding {
            idx,
            ecosystem: spec.ecosystem,
            label: spec.label,
            category: spec.category,
            risk: spec.risk,
            is_dir: true,
            path: res.rel_path(idx),
            logical_bytes: e.sub_logical,
            allocated_bytes: e.sub_allocated,
            files: e.sub_files as u64,
            reason: spec.reason,
            suggested_command: spec.suggested_command,
        });
    }

    // Loose high-value files outside claimed directories
    for (idx, e) in res.files() {
        if e.is_link_dup || under_claimed(res, idx, &claimed) {
            continue;
        }
        let name_l = res.name(idx).to_lowercase();
        let path_l = norm_path(&res.rel_path(idx));
        let full_l = full_path_l(&target_l, &path_l);
        if let Some(spec) = match_loose_file(&name_l, e.logical, &full_l) {
            findings.push(AppFinding {
                idx,
                ecosystem: spec.ecosystem,
                label: spec.label,
                category: spec.category,
                risk: spec.risk,
                is_dir: false,
                path: res.rel_path(idx),
                logical_bytes: e.logical,
                allocated_bytes: e.allocated,
                files: 1,
                reason: spec.reason,
                suggested_command: spec.suggested_command,
            });
        }
    }

    findings.sort_by_key(|f| std::cmp::Reverse(f.logical_bytes));

    let mut cat_map: HashMap<&'static str, (u64, u64, u64)> = HashMap::new();
    let mut total_logical_bytes = 0u64;
    let mut total_allocated_bytes = 0u64;
    let mut regenerable_bytes = 0u64;
    let mut review_bytes = 0u64;
    let mut system_critical_bytes = 0u64;

    for f in &findings {
        total_logical_bytes = total_logical_bytes.saturating_add(f.logical_bytes);
        total_allocated_bytes = total_allocated_bytes.saturating_add(f.allocated_bytes);
        match f.risk {
            "regenerable" => regenerable_bytes = regenerable_bytes.saturating_add(f.logical_bytes),
            "system_critical" => {
                system_critical_bytes = system_critical_bytes.saturating_add(f.logical_bytes)
            }
            _ => review_bytes = review_bytes.saturating_add(f.logical_bytes),
        }
        let slot = cat_map.entry(f.category).or_insert((0, 0, 0));
        slot.0 += 1;
        slot.1 = slot.1.saturating_add(f.logical_bytes);
        slot.2 = slot.2.saturating_add(f.allocated_bytes);
    }

    let mut categories: Vec<CategoryTotal> = cat_map
        .into_iter()
        .map(
            |(category, (count, logical_bytes, allocated_bytes))| CategoryTotal {
                category,
                count,
                logical_bytes,
                allocated_bytes,
            },
        )
        .collect();
    categories.sort_by_key(|c| std::cmp::Reverse(c.logical_bytes));

    if top > 0 && findings.len() > top {
        findings.truncate(top);
    }

    AppsReport {
        target: res.meta.target.clone(),
        engine: res.meta.source.json_name().to_string(),
        findings,
        categories,
        total_logical_bytes,
        total_allocated_bytes,
        regenerable_bytes,
        review_bytes,
        system_critical_bytes,
        warnings: res.meta.warnings.clone(),
    }
}

pub fn apps_json(rep: &AppsReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "apps",
        "target": rep.target,
        "engine": rep.engine,
        "totals": {
            "findings": rep.findings.len(),
            "logical_bytes": rep.total_logical_bytes,
            "allocated_bytes": rep.total_allocated_bytes,
            "regenerable_bytes": rep.regenerable_bytes,
            "review_bytes": rep.review_bytes,
            "system_critical_bytes": rep.system_critical_bytes,
        },
        "categories": rep.categories.iter().map(|c| json!({
            "category": c.category,
            "count": c.count,
            "logical_bytes": c.logical_bytes,
            "allocated_bytes": c.allocated_bytes,
        })).collect::<Vec<_>>(),
        "items": rep.findings.iter().map(|f| json!({
            "ecosystem": f.ecosystem,
            "label": f.label,
            "category": f.category,
            "risk": f.risk,
            "type": if f.is_dir { "dir" } else { "file" },
            "path": f.path,
            "logical_bytes": f.logical_bytes,
            "allocated_bytes": f.allocated_bytes,
            "files": f.files,
            "reason": f.reason,
            "suggested_command": f.suggested_command,
        })).collect::<Vec<_>>(),
        "warnings": rep.warnings,
    })
}

pub fn print_apps(rep: &AppsReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  ECOSYSTEMS & AI MODELS"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    if rep.findings.is_empty() {
        println!(
            "  {}",
            pal.gray(
                "No known AI model stores, dev caches, virtual disks, or system footprints found."
            )
        );
        println!();
        return;
    }

    println!(
        "  {}  {} total  ·  {} regenerable  ·  {} review  ·  {} system",
        pal.gray("Totals "),
        pal.bold(&human_size(rep.total_logical_bytes)),
        pal.green(&human_size(rep.regenerable_bytes)),
        pal.cyan(&human_size(rep.review_bytes)),
        pal.yellow(&human_size(rep.system_critical_bytes)),
    );

    if !rep.categories.is_empty() {
        println!();
        for c in &rep.categories {
            let p = pct(c.logical_bytes, rep.total_logical_bytes.max(1));
            println!(
                "    {}  {}  {:>5.1}%  {}",
                pal.gray(&format::pad(c.category, 16, false)),
                format::pad(&human_size(c.logical_bytes), 10, true),
                p,
                pal.gray(&format!("{} item(s)", human_count(c.count)))
            );
        }
    }

    println!();
    for f in &rep.findings {
        let risk_c = match f.risk {
            "regenerable" => pal.green(f.risk),
            "system_critical" => pal.yellow(f.risk),
            _ => pal.cyan(f.risk),
        };
        println!(
            "  {}  {}  [{}]  {}",
            pal.bold(&format::pad(&human_size(f.logical_bytes), 10, true)),
            pal.bold(f.label),
            risk_c,
            pal.gray(f.category)
        );
        println!("    {}  {}", pal.gray("path:"), f.path);
        println!(
            "    {}  {}",
            pal.gray("hint:"),
            pal.cyan(f.suggested_command)
        );
    }

    if !rep.warnings.is_empty() {
        println!();
        for warn in &rep.warnings {
            println!("  {} {}", pal.yellow("!"), pal.yellow(warn));
        }
    }
    println!();
}
