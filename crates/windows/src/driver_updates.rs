//! One-shot, metadata-only Windows Update Agent driver search.

use crate::{drivers::update_matches::Matches, schedule::Apartment};
use optimizer_core::DriverDevice;
use std::{collections::HashSet, io};
use time::OffsetDateTime;
use windows::{
    Win32::{
        Foundation::VARIANT_BOOL,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance},
            UpdateAgent::{
                ISearchResult, IUpdate, IUpdateSession, IWindowsDriverUpdate, UpdateSession,
                orcSucceeded, orcSucceededWithErrors,
            },
        },
    },
    core::{BSTR, Interface},
};

const SEARCH_CRITERIA: &str = "IsInstalled=0 and IsHidden=0 and Type='Driver'";
const MAX_DETAILS: i32 = 256;

#[derive(Debug)]
pub struct Check {
    pub completed_at: OffsetDateTime,
    pub count: i32,
    pub warnings: i32,
    pub search_complete: bool,
    pub matching_partial: bool,
    pub offers: Vec<Offer>,
}

#[derive(Debug)]
pub struct Offer {
    pub title: String,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub device: Option<DriverDevice>,
    pub ambiguous: bool,
}

impl Check {
    pub fn no_offers(&self) -> bool {
        self.search_complete && self.count == 0
    }
}

pub fn check() -> io::Result<Check> {
    // All WUA interfaces are acquired, used, and released on this one-shot MTA thread.
    let _apartment = Apartment::initialize().map_err(wua_error)?;
    let result = search().map_err(wua_error)?;
    // The search result and its collections are owned in this apartment.
    let (code, warnings, updates, count) = unsafe {
        let code = result.ResultCode().map_err(wua_error)?;
        if code != orcSucceeded && code != orcSucceededWithErrors {
            return Err(io::Error::other(format!(
                "Windows Update search returned status {}.",
                code.0
            )));
        }
        let warnings = result
            .Warnings()
            .and_then(|list| list.Count())
            .map_err(wua_error)?;
        let updates = result.Updates().map_err(wua_error)?;
        let count = updates.Count().map_err(wua_error)?;
        (code, warnings, updates, count)
    };
    if count < 0 || warnings < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows Update returned an invalid result count.",
        ));
    }
    let mut entries = Vec::new();
    let mut search_complete = code == orcSucceeded && warnings == 0 && count <= MAX_DETAILS;
    for index in 0..count.min(MAX_DETAILS) {
        // The index belongs to this live zero-based WUA result collection.
        let result = unsafe { updates.get_Item(index).and_then(offer_metadata) };
        match result {
            Ok(offer) => entries.push(offer),
            Err(_) => search_complete = false,
        }
    }
    let ids: HashSet<_> = entries
        .iter()
        .filter_map(|entry| entry.id.clone())
        .collect();
    let completed_at = OffsetDateTime::now_utc();
    let matches = Matches::collect(&ids, completed_at);
    let offers = entries
        .into_iter()
        .map(|entry| {
            let (device, ambiguous) = entry
                .id
                .as_deref()
                .map(|id| matches.association(id))
                .unwrap_or_default();
            Offer {
                title: entry.title,
                model: entry.model,
                provider: entry.provider,
                device: device.cloned(),
                ambiguous,
            }
        })
        .collect();
    Ok(Check {
        completed_at,
        count,
        warnings,
        search_complete,
        matching_partial: matches.partial,
        offers,
    })
}

fn search() -> windows::core::Result<ISearchResult> {
    // The caller initialized COM and owns the apartment through result use.
    // Fixed BSTR arguments live through the calls. Searcher options are local
    // to this object. The default server selection respects Windows policy.
    unsafe {
        let session: IUpdateSession = CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)?;
        let searcher = session.CreateUpdateSearcher()?;
        searcher.SetCanAutomaticallyUpgradeService(VARIANT_BOOL(0))?;
        searcher.SetOnline(VARIANT_BOOL(-1))?;
        searcher.Search(&BSTR::from(SEARCH_CRITERIA))
    }
}

struct Metadata {
    title: String,
    id: Option<String>,
    model: Option<String>,
    provider: Option<String>,
}

fn offer_metadata(update: IUpdate) -> windows::core::Result<Metadata> {
    // These owned interfaces and BSTRs remain on the WUA search thread. A driver
    // offer stays visible when Windows cannot supply the optional device metadata.
    unsafe {
        let title =
            safe_label(update.Title()?).unwrap_or_else(|| "Driver update title unavailable".into());
        let mut entry = Metadata {
            title,
            id: None,
            model: None,
            provider: None,
        };
        if let Ok(driver) = update.cast::<IWindowsDriverUpdate>() {
            entry.id = driver
                .DriverHardwareID()
                .ok()
                .filter(|id| !id.is_empty() && id.len() <= 1024)
                .and_then(|id| String::from_utf16(id.as_wide()).ok())
                .map(|id| id.to_ascii_uppercase());
            entry.model = driver.DriverModel().ok().and_then(safe_label);
            entry.provider = driver.DriverProvider().ok().and_then(safe_label);
        }
        Ok(entry)
    }
}

fn safe_label(value: BSTR) -> Option<String> {
    let text: String = char::decode_utf16(value.as_wide().iter().copied())
        .filter_map(Result::ok)
        .filter(|c| !c.is_control() && !matches!(*c, '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .take(256)
        .collect();
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn wua_error(error: windows::core::Error) -> io::Error {
    io::Error::other(format!(
        "Windows Update returned 0x{:08X}.",
        error.code().0 as u32
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_empty_search_does_not_mean_no_updates() {
        let mut check = Check {
            completed_at: OffsetDateTime::UNIX_EPOCH,
            count: 0,
            warnings: 1,
            search_complete: false,
            matching_partial: false,
            offers: Vec::new(),
        };
        assert!(!check.no_offers());
        check.warnings = 0;
        check.search_complete = true;
        assert!(check.no_offers());
        check.count = 1;
        assert!(!check.no_offers());
    }

    #[test]
    #[ignore = "Performs a one-shot online Windows Update driver metadata search on this PC"]
    fn native_driver_update_check() {
        let started = std::time::Instant::now();
        let result = check().unwrap();
        println!("Elapsed: {:?}", started.elapsed());
        println!(
            "Offers: {}, warnings: {}, complete: {}, device matching partial: {}",
            result.count, result.warnings, result.search_complete, result.matching_partial
        );
        for offer in &result.offers {
            println!(
                "{} | model: {} | installed match: {} | installed version: {}",
                offer.title,
                offer.model.as_deref().unwrap_or("unavailable"),
                offer
                    .device
                    .as_ref()
                    .and_then(|device| device.name.as_deref())
                    .unwrap_or("unavailable"),
                offer
                    .device
                    .as_ref()
                    .and_then(|device| device.version.as_deref())
                    .unwrap_or("unavailable")
            );
        }
        if result.search_complete {
            assert_eq!(result.count as usize, result.offers.len());
        }
    }
}
