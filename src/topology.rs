//! The CPUs this process may use, for sizing worker pools.
//!
//! Four-way AVX2 workers are sized by physical cores. In our measurements a
//! second worker on a core's other hardware thread gained at most 1%
//! (i9-14900K) and could lose throughput: on an i9-12900, 16 workers hashed
//! 384 files at 8.7 GiB/s and 24 at 7.1; on an i7-10610U, 4 workers hashed 32
//! files at 2.2 GiB/s and 8 at 1.1. Linux reports the topology in sysfs;
//! elsewhere, or if anything is unreadable, physical = logical and the CPU is
//! treated as uniform.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::thread;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topology {
	/// Hardware threads available to this process (affinity and cgroup
	/// quota included), as `std::thread::available_parallelism` reports.
	pub logical: usize,
	/// Distinct physical cores among the allowed hardware threads, never
	/// more than `logical`.
	pub physical: usize,
	/// The allowed CPUs mix performance and efficiency cores (Intel hybrid).
	pub hybrid: bool,
}

/// The topology, detected once per process (a few small sysfs reads).
pub fn get() -> Topology {
	static TOPOLOGY: OnceLock<Topology> = OnceLock::new();
	*TOPOLOGY.get_or_init(detect)
}

fn detect() -> Topology {
	let logical = thread::available_parallelism().map_or(1, usize::from);
	let (physical, hybrid) = sysfs().map_or((logical, false), |(p, h)| (p.clamp(1, logical), h));
	Topology {
		logical,
		physical,
		hybrid,
	}
}

#[cfg(target_os = "linux")]
fn sysfs() -> Option<(usize, bool)> {
	use std::fs;
	let status = fs::read_to_string("/proc/self/status").ok()?;
	let allowed = status
		.lines()
		.find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
		.and_then(|list| parse_cpu_list(list.trim()))?;
	let cores = count_cores(&allowed, |cpu| {
		let dir = format!("/sys/devices/system/cpu/cpu{cpu}/topology");
		fs::read_to_string(format!("{dir}/core_cpus_list"))
			.or_else(|_| fs::read_to_string(format!("{dir}/thread_siblings_list")))
			.ok()
	})?;
	// Intel hybrid parts list each core type's CPUs under its own PMU.
	let has = |kind: &str| {
		fs::read_to_string(format!("/sys/devices/{kind}/cpus"))
			.ok()
			.and_then(|list| parse_cpu_list(list.trim()))
	};
	Some((cores, mixes(&allowed, has("cpu_core"), has("cpu_atom"))))
}

#[cfg(not(target_os = "linux"))]
fn sysfs() -> Option<(usize, bool)> {
	None
}

/// Whether the allowed CPUs include both performance and efficiency cores.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mixes(allowed: &[usize], big: Option<Vec<usize>>, little: Option<Vec<usize>>) -> bool {
	let any = |kind: Option<Vec<usize>>| {
		kind.is_some_and(|cpus| cpus.iter().any(|c| allowed.contains(c)))
	};
	any(big) && any(little)
}

/// Groups `allowed` CPUs into cores using each CPU's sibling list, reading
/// one sibling list per core.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn count_cores(allowed: &[usize], siblings_of: impl Fn(usize) -> Option<String>) -> Option<usize> {
	let mut seen = BTreeSet::new();
	let mut cores = 0;
	for &cpu in allowed {
		if seen.contains(&cpu) {
			continue;
		}
		let siblings = parse_cpu_list(siblings_of(cpu)?.trim())?;
		if !siblings.contains(&cpu) {
			return None;
		}
		seen.extend(siblings);
		cores += 1;
	}
	(cores > 0).then_some(cores)
}

/// Parses a kernel CPU list such as `0-3,8,10-11`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_cpu_list(s: &str) -> Option<Vec<usize>> {
	let mut cpus = Vec::new();
	for part in s.split(',').filter(|p| !p.is_empty()) {
		let (lo, hi) = part.split_once('-').unwrap_or((part, part));
		let (lo, hi): (usize, usize) = (lo.parse().ok()?, hi.parse().ok()?);
		if lo > hi || hi - lo > 1 << 16 {
			return None;
		}
		cpus.extend(lo..=hi);
	}
	(!cpus.is_empty()).then_some(cpus)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn cpu_lists() {
		assert_eq!(
			parse_cpu_list("0-3,8,10-11"),
			Some(vec![0, 1, 2, 3, 8, 10, 11])
		);
		assert_eq!(parse_cpu_list("16"), Some(vec![16]));
		assert_eq!(parse_cpu_list(""), None);
		assert_eq!(parse_cpu_list("3-1"), None);
		assert_eq!(parse_cpu_list("x"), None);
	}

	/// An i9-12900: CPUs 0-15 are eight hyperthreaded P-cores (pairs 0-1,
	/// 2-3, ...), 16-23 are eight E-cores.
	fn hybrid(cpu: usize) -> Option<String> {
		Some(if cpu < 16 {
			format!("{}-{}", cpu & !1, cpu | 1)
		} else {
			format!("{cpu}\n")
		})
	}

	#[test]
	fn counts_hybrid_cores() {
		let all: Vec<usize> = (0..24).collect();
		assert_eq!(count_cores(&all, hybrid), Some(16));
		// taskset -c 0,1,2,16: two P-cores and one E-core
		assert_eq!(count_cores(&[0, 1, 2, 16], hybrid), Some(3));
		// no SMT
		assert_eq!(count_cores(&[0, 1, 2, 3], |c| Some(c.to_string())), Some(4));
	}

	#[test]
	fn unreadable_or_inconsistent_topology_is_unknown() {
		assert_eq!(count_cores(&[0, 1], |_| None), None);
		assert_eq!(count_cores(&[0, 1], |_| Some("5".into())), None);
	}

	#[test]
	fn hybrid_needs_both_kinds_allowed() {
		let (p, e) = (Some((0..16).collect()), Some((16..24).collect()));
		assert!(mixes(&[0, 1, 16], p.clone(), e.clone()));
		assert!(!mixes(&[0, 1, 2], p.clone(), e.clone())); // taskset to P-cores
		assert!(!mixes(&[16, 17], p, e));
		assert!(!mixes(&[0, 1], None, None)); // not hybrid, or not Intel
	}

	#[test]
	fn this_machine_is_consistent() {
		let t = get();
		assert!(t.physical >= 1 && t.physical <= t.logical, "{t:?}");
	}
}
