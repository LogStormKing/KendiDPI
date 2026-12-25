//! Dosya yolları ve günlük (dosya, konsol, pencere).

use chrono::{NaiveDate, NaiveDateTime};
use kendidpi_engine::system;
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const LOG_MAX_BYTES: u64 = 2_000_000;
const LOG_BACKUPS: usize = 3;

// ============================================================================ yollar

#[derive(Clone)]
pub struct AppPaths {
    pub here: PathBuf,
    pub log_dir: PathBuf,
    pub default_domains: PathBuf,
    pub loglar_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));

        let mut here = exe_dir;
        if !here.join("WinDivert.dll").exists() {
            if let Some(parent) = here.parent() {
                let alt = parent.join("KendiDPI");
                if alt.join("WinDivert.dll").exists() {
                    here = alt;
                }
            }
        }
        let log_dir = here.join("logs");
        let default_domains = here.join("domains.txt");
        // Depodan çalışırken izleyici kayıtları depo kökündeki loglar/ klasörüne yazılır
        let loglar_dir = match here.parent() {
            Some(kok) if kok.join("kendidpi-rs").is_dir() => kok.join("loglar"),
            _ => here.join("loglar"),
        };
        Self { here, log_dir, default_domains, loglar_dir }
    }
}

// ============================================================================ yerel zaman & günlük

pub fn local_now() -> NaiveDateTime {
    let (y, m, d, h, mi, s) = system::local_datetime_parts();
    NaiveDate::from_ymd_opt(y, m, d)
        .and_then(|date| date.and_hms_opt(h, mi, s))
        .unwrap_or_else(|| NaiveDate::from_ymd_opt(1970, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap())
}

struct FileSink {
    path: PathBuf,
}

impl FileSink {
    fn write_line(&mut self, line: &str) {
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= LOG_MAX_BYTES {
                self.rotate();
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn rotate(&self) {
        for i in (1..=LOG_BACKUPS).rev() {
            let dst = backup_path(&self.path, i);
            if i == LOG_BACKUPS {
                let _ = fs::remove_file(&dst);
            }
            let src = if i == 1 { self.path.clone() } else { backup_path(&self.path, i - 1) };
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
    }
}

fn backup_path(base: &Path, n: usize) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

struct AppLogger {
    level: LevelFilter,
    console: bool,
    file: Mutex<FileSink>,
}

impl Log for AppLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        // Pencere kitaplığının bilgi satırları kullanıcıyı ilgilendirmez; uyarıları yazılır
        let bizim = metadata.target().to_ascii_lowercase().starts_with("kendidpi");
        metadata.level() <= if bizim { self.level } else { LevelFilter::Warn }
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let now = local_now();
        let lvl = match record.level() {
            Level::Error => "ERROR  ",
            Level::Warn => "WARNING",
            Level::Info => "INFO   ",
            Level::Debug => "DEBUG  ",
            Level::Trace => "TRACE  ",
        };
        if self.console {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{} {} {}", now.format("%H:%M:%S"), lvl, record.args());
        }
        let file_line = format!("{} {} {}\n", now.format("%Y-%m-%d %H:%M:%S"), lvl, record.args());
        self.file.lock().unwrap_or_else(|e| e.into_inner()).write_line(&file_line);
        satir_ekle(record.level(), format!("{}  {}", now.format("%H:%M:%S"), record.args()));
    }

    fn flush(&self) {
        let _ = io::stdout().flush();
    }
}

static LOGGER: OnceLock<AppLogger> = OnceLock::new();

pub fn setup_logging(log_dir: &Path, verbose: bool, console: bool) {
    if LOGGER.get().is_some() {
        return;
    }
    let _ = fs::create_dir_all(log_dir);
    let level = if verbose { LevelFilter::Debug } else { LevelFilter::Info };
    let logger = AppLogger {
        level,
        console,
        file: Mutex::new(FileSink { path: log_dir.join("dpi.log") }),
    };
    if LOGGER.set(logger).is_ok() {
        if let Some(l) = LOGGER.get() {
            let _ = log::set_logger(l);
            log::set_max_level(level);
        }
    }
}


// ============================================================================ penceredeki kayıt

/// Pencerede gösterilen son satırlar. Pencere kapalıyken de birikir, sınırı aşınca eskiler düşer.
static SATIRLAR: Mutex<VecDeque<(Level, String)>> = Mutex::new(VecDeque::new());
const SATIR_SINIRI: usize = 2000;

pub fn satir_ekle(seviye: Level, metin: String) {
    let mut s = SATIRLAR.lock().unwrap_or_else(|e| e.into_inner());
    for m in metin.lines() {
        if s.len() >= SATIR_SINIRI {
            s.pop_front();
        }
        s.push_back((seviye, m.to_string()));
    }
}

pub fn satirlar<R>(f: impl FnOnce(&mut VecDeque<(Level, String)>) -> R) -> R {
    f(&mut SATIRLAR.lock().unwrap_or_else(|e| e.into_inner()))
}
