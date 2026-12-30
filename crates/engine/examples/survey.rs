//! Read-only: what would each scan mode offer for every installed app?
//! `survey` prints totals (`@store` or `@s-z` for a part of the list), `survey <text>` prints the items for matching apps.
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use oxide_engine::fingerprint::Fingerprint;
use oxide_engine::model::*;
use oxide_engine::*;

fn main() {
    let filter = std::env::args().nth(1).map(|s| s.to_lowercase());
    let t = Instant::now();
    let desktop = inventory::list();
    let store = store_apps::list();
    println!("{} desktop ({} visible), {} store, {:?}", desktop.len(), desktop.iter().filter(|a| !a.hidden).count(), store.len(), t.elapsed());
    let mut all = desktop.clone();
    all.extend(store);
    let picks: Vec<&App> = all
        .iter()
        .filter(|a| !a.hidden)
        .filter(|a| filter.as_ref().is_none_or(|f| match f.as_str() {
            "@store" => a.kind == AppKind::Store,
            "@s-z" => a.kind != AppKind::Store && !a.name.starts_with(|c: char| ('A'..='R').contains(&c.to_ascii_uppercase())),
            _ => a.name.to_lowercase().contains(f),
        }))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(a) = picks.get(i) else { break };
                let t = Instant::now();
                let fp = Fingerprint::capture(a, &all);
                let dirs = fp.dirs.clone();
                let loose = fp.loose_dirs.clone();
                let found = scan::run(fp, &all, ScanMode::Advanced, &AtomicBool::new(false), &|_, _| {});
                let n = |c| found.iter().filter(|l| l.confidence == c).count();
                let mut o = format!(
                    "{:<44.44} certain {:>3} strong {:>2} possible {:>2} {:>6}ms dirs={dirs:?} loose={loose:?}\n",
                    a.name, n(Confidence::Certain), n(Confidence::Strong), n(Confidence::Possible), t.elapsed().as_millis()
                );
                for l in &found {
                    if filter.as_ref().is_some_and(|f| !f.starts_with('@')) || l.confidence != Confidence::Certain {
                        o.push_str(&format!("    {:?} {:?} {} {} — {}\n", l.confidence, l.kind, l.path, l.value.clone().unwrap_or_default(), l.reason));
                    }
                }
                print!("{o}");
            });
        }
    });
    println!("total {:?}", t.elapsed());
}
