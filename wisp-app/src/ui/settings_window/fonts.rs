//! Cross-platform system font loading (Unix read-only `mmap` shared via `Arc` to avoid copying multi-MB TTC files)

use std::path::Path;
#[cfg(not(target_os = "windows"))]
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(target_os = "macos")]
use egui::FontTweak;
#[cfg(target_os = "macos")]
use egui::epaint::text::VariationCoords;
use egui::{FontData, FontDefinitions, FontFamily, FontId};

const MEDIUM_FAMILY: &str = "medium";
const SEMIBOLD_FAMILY: &str = "semibold";
const MONO_MEDIUM_FAMILY: &str = "mono_medium";

type FontBlob = Arc<dyn AsRef<[u8]> + Send + Sync>;

#[cfg(unix)]
struct MappedFontFile {
    len: usize,
    ptr: *mut libc::c_void,
}

#[cfg(not(unix))]
struct MappedFontFile {
    bytes: Vec<u8>,
}

/// Cross-platform system font bundle grouped by regular, medium, semibold CJK, and monospace faces
pub struct SystemFontBundle {
    mono: Option<FontData>,
    mono_medium: Option<FontData>,

    cjk_body: Option<FontData>,
    cjk_medium: Option<FontData>,
    cjk_semibold: Option<FontData>,
}

impl SystemFontBundle {
    /// Loads host OS fonts, sharing a single read-only mapping across font weights when possible
    pub fn load() -> Self {
        #[cfg(target_os = "macos")]
        {
            load_macos_fonts()
        }

        #[cfg(target_os = "windows")]
        {
            load_windows_fonts()
        }

        #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
        {
            load_linux_fonts()
        }
    }

    /// Registers loaded faces into `ctx` proportional, medium, semibold, and monospace families
    pub fn install(self, ctx: &egui::Context) {
        let mut fonts = FontDefinitions::default();

        if let Some(cjk_body) = self.cjk_body {
            fonts.font_data.insert(String::from("cjk_body"), Arc::new(cjk_body));
        }
        if let Some(cjk_medium) = self.cjk_medium {
            fonts.font_data.insert(String::from("cjk_medium"), Arc::new(cjk_medium));
        }
        if let Some(cjk_semibold) = self.cjk_semibold {
            fonts.font_data.insert(String::from("cjk_semibold"), Arc::new(cjk_semibold));
        }
        if let Some(mono) = self.mono {
            fonts.font_data.insert(String::from("sys_mono"), Arc::new(mono));
        }
        if let Some(mono_medium) = self.mono_medium {
            fonts.font_data.insert(String::from("sys_mono_medium"), Arc::new(mono_medium));
        }

        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional)
            && fonts.font_data.contains_key("cjk_body")
        {
            prop.insert(0, String::from("cjk_body"));
        }

        let mut medium_chain = Vec::new();
        if fonts.font_data.contains_key("cjk_medium") {
            medium_chain.push(String::from("cjk_medium"));
        }
        if let Some(prop) = fonts.families.get(&FontFamily::Proportional) {
            medium_chain.extend(prop.iter().cloned());
        }
        fonts.families.insert(FontFamily::Name(Arc::from(MEDIUM_FAMILY)), medium_chain);

        let mut semibold_chain = Vec::new();
        if fonts.font_data.contains_key("cjk_semibold") {
            semibold_chain.push(String::from("cjk_semibold"));
        }
        if fonts.font_data.contains_key("cjk_medium") {
            semibold_chain.push(String::from("cjk_medium"));
        }
        if let Some(prop) = fonts.families.get(&FontFamily::Proportional) {
            semibold_chain.extend(prop.iter().cloned());
        }
        fonts.families.insert(FontFamily::Name(Arc::from(SEMIBOLD_FAMILY)), semibold_chain);

        if let Some(mono_family) = fonts.families.get_mut(&FontFamily::Monospace) {
            if fonts.font_data.contains_key("sys_mono") {
                mono_family.insert(0, String::from("sys_mono"));
            }
            if fonts.font_data.contains_key("cjk_body") {
                mono_family.push(String::from("cjk_body"));
            }
        }

        let mut mono_medium_chain = Vec::new();
        if fonts.font_data.contains_key("sys_mono_medium") {
            mono_medium_chain.push(String::from("sys_mono_medium"));
        }
        if let Some(mono_family) = fonts.families.get(&FontFamily::Monospace) {
            mono_medium_chain.extend(mono_family.iter().filter(|name| name.as_str() != "cjk_body").cloned());
        }
        if fonts.font_data.contains_key("cjk_medium") {
            mono_medium_chain.push(String::from("cjk_medium"));
        }
        if fonts.font_data.contains_key("cjk_body") {
            mono_medium_chain.push(String::from("cjk_body"));
        }
        fonts.families.insert(FontFamily::Name(Arc::from(MONO_MEDIUM_FAMILY)), mono_medium_chain);

        ctx.set_fonts(fonts);
    }

    /// Returns medium-weight font id for form labels and switches
    pub fn medium(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(MEDIUM_FAMILY)))
    }

    /// Returns semibold-weight font id for headings and primary buttons
    pub fn semibold(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(SEMIBOLD_FAMILY)))
    }

    /// Returns medium-weight monospace font id for technical inputs
    pub fn mono_medium(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(MONO_MEDIUM_FAMILY)))
    }
}

#[cfg(unix)]
impl MappedFontFile {
    fn open(path: &Path) -> Option<Self> {
        use std::os::fd::AsRawFd as _;

        let file = std::fs::File::open(path).ok()?;
        let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
        if len == 0 {
            return None;
        }

        // SAFETY: Maps an immutable system font file as PROT_READ MAP_PRIVATE; unmapped on Drop.
        let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_PRIVATE, file.as_raw_fd(), 0) };
        if ptr == libc::MAP_FAILED {
            return None;
        }

        Some(Self { len, ptr })
    }
}

#[cfg(unix)]
// SAFETY: Mapping is immutable PROT_READ memory valid for the lifetime of `MappedFontFile`.
unsafe impl Send for MappedFontFile {}

#[cfg(unix)]
// SAFETY: Immutable read-only slice is safe to share across threads.
unsafe impl Sync for MappedFontFile {}

#[cfg(unix)]
impl AsRef<[u8]> for MappedFontFile {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.len` bytes mapped by `libc::mmap` and remains valid until `Drop`.
        unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }
}

#[cfg(unix)]
impl Drop for MappedFontFile {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap` call.
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

#[cfg(not(unix))]
impl MappedFontFile {
    fn open(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        (!bytes.is_empty()).then_some(Self { bytes })
    }
}

#[cfg(not(unix))]
impl AsRef<[u8]> for MappedFontFile {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn map_font_file(path: &Path) -> Option<FontBlob> {
    MappedFontFile::open(path).map(|mapped| Arc::new(mapped) as FontBlob)
}

fn map_first_font(candidates: &[&str]) -> Option<FontData> {
    candidates.iter().find_map(|p| map_font_file(Path::new(p))).map(|blob| FontData::from_blob(blob, 0))
}

#[cfg(target_os = "macos")]
fn load_macos_fonts() -> SystemFontBundle {
    let mono = map_font_file(Path::new("/System/Library/Fonts/Menlo.ttc")).map(|blob| FontData::from_blob(blob, 0));
    let mono_medium = map_font_file(Path::new("/System/Library/Fonts/SFNSMono.ttf")).map(|blob| {
        let coords = VariationCoords::new([(b"wght", 483.535), (b"YAXS", 320.702)]);
        let tweak = FontTweak {
            coords,
            ..FontTweak::default()
        };
        FontData::from_blob(blob, 0).tweak(tweak)
    });

    if let Some(path) = find_macos_pingfang()
        && let Some(blob) = map_font_file(&path)
    {
        let data = (*blob).as_ref();
        let regular_idx = find_ttc_face_index(data, &["PingFang SC", "PingFang SC Regular", "苹方-简", "苹方-简 常规体"]).unwrap_or(0);
        let medium_idx = find_ttc_face_index(data, &["PingFang SC Medium", "苹方-简 中黑体"]).unwrap_or(regular_idx);
        let semibold_idx = find_ttc_face_index(data, &["PingFang SC Semibold", "苹方-简 中粗体"]).unwrap_or(medium_idx);

        return SystemFontBundle {
            mono,
            mono_medium,
            cjk_body: Some(FontData::from_blob(Arc::clone(&blob), regular_idx)),
            cjk_medium: Some(FontData::from_blob(Arc::clone(&blob), medium_idx)),
            cjk_semibold: Some(FontData::from_blob(blob, semibold_idx)),
        };
    }

    let fallback = map_first_font(&[
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ]);

    SystemFontBundle {
        mono,
        mono_medium,
        cjk_body: fallback.clone(),
        cjk_medium: fallback.clone(),
        cjk_semibold: fallback,
    }
}

#[cfg(target_os = "windows")]
fn load_windows_fonts() -> SystemFontBundle {
    let mono = map_first_font(&[r"C:\Windows\Fonts\consola.ttf"]);
    let cjk_body = map_first_font(&[r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\msyh.ttf", r"C:\Windows\Fonts\simhei.ttf"]);
    let cjk_bold = map_first_font(&[r"C:\Windows\Fonts\msyhbd.ttc"]).or_else(|| cjk_body.clone());

    SystemFontBundle {
        mono,
        cjk_body,
        mono_medium: None,
        cjk_medium: cjk_bold.clone(),
        cjk_semibold: cjk_bold,
    }
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn load_linux_fonts() -> SystemFontBundle {
    let mut cache = std::collections::HashMap::new();
    let mono_fallbacks = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ];
    let body_fallbacks = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/google-noto-sans-cjk-ttc/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    ];
    let medium_fallbacks = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Medium.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Medium.ttc",
        "/usr/share/fonts/google-noto-sans-cjk-ttc/NotoSansCJK-Medium.ttc",
    ];
    let bold_fallbacks = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc",
        "/usr/share/fonts/google-noto-sans-cjk-ttc/NotoSansCJK-Bold.ttc",
    ];

    let mono = fc_match_font("monospace", &mut cache).or_else(|| map_first_font(&mono_fallbacks));
    let mono_medium = fc_match_font("monospace:weight=medium", &mut cache);
    let cjk_body = fc_match_font("sans-serif:lang=zh-cn:weight=regular", &mut cache).or_else(|| map_first_font(&body_fallbacks));
    let cjk_medium =
        fc_match_font("sans-serif:lang=zh-cn:weight=medium", &mut cache).or_else(|| map_first_font(&medium_fallbacks)).or_else(|| cjk_body.clone());
    let cjk_semibold =
        fc_match_font("sans-serif:lang=zh-cn:weight=semibold", &mut cache).or_else(|| map_first_font(&bold_fallbacks)).or_else(|| cjk_medium.clone());

    SystemFontBundle {
        mono,
        cjk_body,
        cjk_medium,
        mono_medium,
        cjk_semibold,
    }
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn fc_match_font(pattern: &str, cache: &mut std::collections::HashMap<PathBuf, FontBlob>) -> Option<FontData> {
    let args = ["--format=%{file}\t%{index}\n", pattern];
    let output = std::process::Command::new("fc-match").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8(output.stdout).ok()?;
    let line = stdout.lines().next()?.trim();
    let (raw_path, raw_index) = line.split_once('\t')?;
    if raw_path.is_empty() {
        return None;
    }

    let path = PathBuf::from(raw_path);
    let index = raw_index.trim().parse::<u32>().unwrap_or(0);
    let blob = match cache.get(&path) {
        Some(existing) => Arc::clone(existing),
        None => {
            let mapped = map_font_file(&path)?;
            cache.insert(path, Arc::clone(&mapped));
            mapped
        }
    };

    Some(FontData::from_blob(blob, index))
}

#[cfg(target_os = "macos")]
fn find_macos_pingfang() -> Option<PathBuf> {
    let direct = Path::new("/System/Library/Fonts/PingFang.ttc");
    if direct.exists() {
        return Some(direct.to_path_buf());
    }

    let assets_root = Path::new("/System/Library/AssetsV2");
    let entries = std::fs::read_dir(assets_root).ok()?;
    for group in entries.flatten() {
        let name = group.file_name();
        if !name.to_str().is_some_and(|s| s.starts_with("com_apple_MobileAsset_Font")) {
            continue;
        }
        let Ok(sub_entries) = std::fs::read_dir(group.path()) else {
            continue;
        };
        for asset in sub_entries.flatten() {
            let candidate = asset.path().join("AssetData").join("PingFang.ttc");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(target_os = "macos")]
fn find_ttc_face_index(data: &[u8], wanted_names: &[&str]) -> Option<u32> {
    if data.len() < 12 || &data[0..4] != b"ttcf" {
        return None;
    }

    let count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let table_end = 12usize.checked_add((count as usize).checked_mul(4)?)?;
    if data.len() < table_end {
        return None;
    }

    for idx in 0..count {
        let off_pos = 12 + (idx as usize) * 4;
        let face_off = u32::from_be_bytes([data[off_pos], data[off_pos + 1], data[off_pos + 2], data[off_pos + 3]]) as usize;
        let names = read_ttf_full_names(data, face_off);
        if names.iter().any(|name| wanted_names.iter().any(|wanted| name == wanted)) {
            return Some(idx);
        }
    }

    None
}

#[cfg(target_os = "macos")]
fn read_ttf_full_names(data: &[u8], face_off: usize) -> Vec<String> {
    let mut result = Vec::new();
    if data.len() < face_off + 12 {
        return result;
    }
    let num_tables = usize::from(u16::from_be_bytes([data[face_off + 4], data[face_off + 5]]));
    let mut name_table_off = None;
    for t in 0..num_tables {
        let entry = face_off + 12 + t * 16;
        if data.len() < entry + 16 {
            return result;
        }
        if &data[entry..entry + 4] == b"name" {
            name_table_off = Some(u32::from_be_bytes([data[entry + 8], data[entry + 9], data[entry + 10], data[entry + 11]]) as usize);
            break;
        }
    }

    let Some(table_off) = name_table_off else {
        return result;
    };
    if data.len() < table_off + 6 {
        return result;
    }
    let n_records = usize::from(u16::from_be_bytes([data[table_off + 2], data[table_off + 3]]));
    let str_storage = table_off + usize::from(u16::from_be_bytes([data[table_off + 4], data[table_off + 5]]));

    for r in 0..n_records {
        let rec = table_off + 6 + r * 12;
        if data.len() < rec + 12 {
            break;
        }
        let platform_id = u16::from_be_bytes([data[rec], data[rec + 1]]);
        let name_id = u16::from_be_bytes([data[rec + 6], data[rec + 7]]);
        let len = usize::from(u16::from_be_bytes([data[rec + 8], data[rec + 9]]));
        let offset = usize::from(u16::from_be_bytes([data[rec + 10], data[rec + 11]]));

        if platform_id == 3 && name_id == 4 {
            let start = str_storage + offset;
            let end = start + len;
            if data.len() >= end && len.is_multiple_of(2) {
                let utf16: Vec<u16> = data[start..end].as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
                if let Ok(name) = String::from_utf16(&utf16) {
                    result.push(name);
                }
            }
        }
    }

    result
}
