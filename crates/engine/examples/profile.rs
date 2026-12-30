//! Read-only: time spent in each scan step for the first app matching a name.
use std::{cell::RefCell, sync::atomic::AtomicBool, time::Instant};
use oxide_engine::{fingerprint::*, model::*, *};
fn main() {
    let f = std::env::args().nth(1).unwrap_or_default().to_lowercase();
    let t = Instant::now();
    let all = inventory::list();
    println!("inventory {:?}", t.elapsed());
    let a = all.iter().find(|a| !a.hidden && a.name.to_lowercase().contains(&f)).unwrap();
    let t = Instant::now();
    let fp = Fingerprint::capture(a, &all);
    println!("capture {:?}", t.elapsed());
    let t = Instant::now();
    let _ = Matcher::new(fp.clone(), &all[1..]);
    println!("matcher {:?}", t.elapsed());
    let last = RefCell::new((String::from("start"), Instant::now()));
    let n = scan::run(fp, &all, ScanMode::Advanced, &AtomicBool::new(false), &|l, _| {
        let mut p = last.borrow_mut();
        println!("  {:<28} {:?}", p.0, p.1.elapsed());
        *p = (l.to_string(), Instant::now());
    });
    println!("  {:<28} {:?}\n{} items", last.borrow().0, last.borrow().1.elapsed(), n.len());
}
