//! Figures about this machine, read from /proc and the file system.
use serde::Serialize;
use std::time::Instant;

#[derive(Serialize, Clone, Default, Debug)]
pub struct Host {
    pub hostname: String,
    pub address: Option<String>,
    /// The server's stable global IPv6 address, when it has one: a second path to it (a route
    /// that blocks IPv4 may carry IPv6). Read again with every sample (it can change).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub cores: usize,
    pub uptime_sec: Option<u64>,
    pub congestion: Option<String>,
    pub cpu_pct: Option<f64>,
    pub mem_pct: Option<f64>,
    pub mem_total: Option<u64>,
    pub disk_pct: Option<f64>,
    pub disk_total: Option<u64>,
    /// Bytes per second over all network interfaces except loopback.
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    /// Every global address of this server (IPv4 first), for choosing the one another server
    /// reaches. An older version sends none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    // The monitor's figures. A server that runs an older version sends none of them.
    /// Load average over 1, 5 and 15 minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load: Option<[f64; 3]>,
    /// Use of each core in percent, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub core_pct: Vec<f32>,
    /// Share of CPU time spent waiting for the disk, and taken by the host of a virtual server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iowait_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steal_pct: Option<f64>,
    /// Memory in use (total minus available), bytes; swap size and use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_used: Option<u64>,
    /// Used bytes of the root file system.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_used: Option<u64>,
    /// Bytes per second read from and written to the disks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_read_bps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_write_bps: Option<f64>,
    /// The busiest processes since the last sample, and the largest ones.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub procs: Vec<Proc>,
}

/// One process for the monitor's list.
#[derive(Serialize, Clone, Default, Debug, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    /// Share of the whole machine's CPU (all cores), percent.
    pub cpu_pct: f32,
    /// Resident memory, bytes.
    pub mem: u64,
}

/// Processes listed: the busiest by CPU and the largest by memory, this many of each.
const PROCS_EACH: usize = 8;

#[derive(Default)]
pub struct HostSampler {
    cpu: Option<(u64, u64)>,
    /// Per core (busy, total) and the whole machine's (iowait, steal, total).
    cores: Vec<(u64, u64)>,
    waits: Option<(u64, u64, u64)>,
    net: Option<(u64, u64, Instant)>,
    disk_io: Option<(u64, u64, Instant)>,
    /// Each process's CPU ticks at the last sample.
    ticks: std::collections::HashMap<u32, u64>,
    ticks_at: Option<Instant>,
    facts: Option<Facts>,
}

/// What does not change while the dashboard runs.
#[derive(Clone)]
struct Facts {
    os: Option<String>,
    kernel: Option<String>,
    address: Option<String>,
    cores: usize,
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}


impl HostSampler {
    pub fn sample(&mut self) -> Host {
        let facts = self
            .facts
            .get_or_insert_with(|| Facts {
                os: os_name(),
                kernel: read("/proc/sys/kernel/osrelease")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                address: crate::manager::local_ip(),
                cores: std::thread::available_parallelism().map_or(1, |n| n.get()),
            })
            .clone();
        let meminfo = read("/proc/meminfo");
        let (mem_pct, mem_total) = meminfo.as_deref().and_then(memory_from).unzip();
        let (mem_used, swap_total, swap_used) = meminfo.as_deref().map(memory_detail).unwrap_or_default();
        let (disk_pct, disk_total, disk_used) = match disk() {
            Some((pct, total, used)) => (Some(pct), Some(total), Some(used)),
            None => (None, None, None),
        };
        let (rx_bps, tx_bps) = self.network().unzip();
        let stat = read("/proc/stat").unwrap_or_default();
        let core_pct = self.cores(&stat);
        let (iowait_pct, steal_pct) = self.waits(&stat).unzip();
        let (disk_read_bps, disk_write_bps) = self.disk_io().unzip();
        Host {
            hostname: hostname(),
            address: facts.address,
            address6: crate::manager::local_ip6().map(|ip| ip.to_string()),
            os: facts.os,
            kernel: facts.kernel,
            cores: facts.cores,
            uptime_sec: read("/proc/uptime")
                .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
                .map(|s| s as u64),
            congestion: read("/proc/sys/net/ipv4/tcp_congestion_control").map(|s| s.trim().to_string()),
            cpu_pct: self.cpu(),
            mem_pct,
            mem_total,
            disk_pct,
            disk_total,
            rx_bps,
            tx_bps,
            addresses: super::server_addresses(),
            load: read("/proc/loadavg").as_deref().and_then(load_from),
            core_pct,
            iowait_pct,
            steal_pct,
            mem_used,
            swap_total,
            swap_used,
            disk_used,
            disk_read_bps,
            disk_write_bps,
            procs: self.processes(facts.cores),
        }
    }

    fn cores(&mut self, stat: &str) -> Vec<f32> {
        let now = core_counters(stat);
        let before = std::mem::replace(&mut self.cores, now.clone());
        if before.len() != now.len() {
            return Vec::new();
        }
        now.iter()
            .zip(&before)
            .map(|((busy, total), (busy0, total0))| {
                let total = total.saturating_sub(*total0);
                if total == 0 { 0.0 } else { (busy.saturating_sub(*busy0) as f64 * 100.0 / total as f64).clamp(0.0, 100.0) as f32 }
            })
            .collect()
    }

    fn waits(&mut self, stat: &str) -> Option<(f64, f64)> {
        let now = wait_counters(stat)?;
        let (iowait0, steal0, total0) = self.waits.replace(now)?;
        let total = now.2.checked_sub(total0).filter(|t| *t > 0)? as f64;
        Some((
            (now.0.saturating_sub(iowait0) as f64 * 100.0 / total).clamp(0.0, 100.0),
            (now.1.saturating_sub(steal0) as f64 * 100.0 / total).clamp(0.0, 100.0),
        ))
    }

    fn disk_io(&mut self) -> Option<(f64, f64)> {
        let disks = whole_disks();
        let (read, written) = disk_counters(&read("/proc/diskstats")?, &disks);
        let now = Instant::now();
        let (read0, written0, at) = self.disk_io.replace((read, written, now))?;
        let seconds = now.duration_since(at).as_secs_f64().max(0.001);
        Some((read.saturating_sub(read0) as f64 / seconds, written.saturating_sub(written0) as f64 / seconds))
    }

    /// The busiest processes since the last sample and the largest ones (each list at most
    /// `PROCS_EACH`, together without repeats).
    fn processes(&mut self, cores: usize) -> Vec<Proc> {
        let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
        let page = page_size();
        let ticks_per_second = clock_ticks();
        let now = Instant::now();
        let seconds = self.ticks_at.map(|at| now.duration_since(at).as_secs_f64()).filter(|s| *s > 0.0);
        let mut ticks = std::collections::HashMap::new();
        let mut all = Vec::new();
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Some(text) = read(&format!("/proc/{pid}/stat")) else { continue };
            let Some((name, used, rss_pages)) = process_from(&text) else { continue };
            ticks.insert(pid, used);
            let cpu_pct = match (seconds, self.ticks.get(&pid)) {
                (Some(seconds), Some(before)) => {
                    let share = used.saturating_sub(*before) as f64 / ticks_per_second / seconds / cores.max(1) as f64;
                    (share * 100.0).clamp(0.0, 100.0) as f32
                }
                _ => 0.0,
            };
            all.push(Proc { pid, name, cpu_pct, mem: rss_pages * page });
        }
        self.ticks = ticks;
        self.ticks_at = Some(now);
        top_processes(all, PROCS_EACH)
    }

    fn cpu(&mut self) -> Option<f64> {
        let (busy, total) = cpu_counters(&read("/proc/stat")?)?;
        let previous = self.cpu.replace((busy, total));
        let (busy0, total0) = previous?;
        let total = total.checked_sub(total0).filter(|t| *t > 0)?;
        Some((busy.saturating_sub(busy0) as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
    }

    fn network(&mut self) -> Option<(f64, f64)> {
        let (rx, tx) = network_counters(&read("/proc/net/dev")?);
        let now = Instant::now();
        let (rx0, tx0, at) = self.net.replace((rx, tx, now))?;
        let seconds = now.duration_since(at).as_secs_f64().max(0.001);
        Some((
            rx.saturating_sub(rx0) as f64 / seconds,
            tx.saturating_sub(tx0) as f64 / seconds,
        ))
    }
}

pub(super) fn hostname() -> String {
    read("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "this server".to_string())
}

fn os_name() -> Option<String> {
    read("/etc/os-release")?.lines().find_map(|line| {
        line.strip_prefix("PRETTY_NAME=")
            .map(|v| v.trim_matches('"').to_string())
    })
}

/// (busy, total) jiffies from the first line of /proc/stat.
fn cpu_counters(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().next()?.strip_prefix("cpu ")?;
    let values: Vec<u64> = line
        .split_whitespace()
        .filter_map(|v| v.parse().ok())
        .collect();
    if values.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal; guest time is already inside user.
    let total: u64 = values.iter().take(8).sum();
    let idle = values[3] + values.get(4).copied().unwrap_or(0);
    Some((total - idle, total))
}

/// Per core (busy, total) jiffies, from the `cpuN` lines of /proc/stat, in order.
fn core_counters(stat: &str) -> Vec<(u64, u64)> {
    stat.lines()
        .filter(|line| line.starts_with("cpu") && line.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
        .filter_map(|line| cpu_counters(&format!("cpu {}", line.split_once(' ')?.1)))
        .collect()
}

/// (iowait, steal, total) jiffies of the whole machine.
fn wait_counters(stat: &str) -> Option<(u64, u64, u64)> {
    let line = stat.lines().next()?.strip_prefix("cpu ")?;
    let values: Vec<u64> = line.split_whitespace().filter_map(|v| v.parse().ok()).collect();
    (values.len() >= 8).then(|| (values[4], values[7], values.iter().take(8).sum()))
}

/// The load average over 1, 5 and 15 minutes.
fn load_from(text: &str) -> Option<[f64; 3]> {
    let mut values = text.split_whitespace().map(|v| v.parse::<f64>().ok());
    Some([values.next()??, values.next()??, values.next()??])
}

/// (memory used, swap total, swap used) in bytes.
fn memory_detail(meminfo: &str) -> (Option<u64>, Option<u64>, Option<u64>) {
    let field = |name: &str| {
        meminfo.lines().find_map(|line| {
            let rest = line.strip_prefix(name)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse::<u64>().ok().map(|kb| kb * 1024)
        })
    };
    let used = field("MemTotal").zip(field("MemAvailable")).map(|(total, available)| total.saturating_sub(available));
    let swap_total = field("SwapTotal");
    let swap_used = swap_total.zip(field("SwapFree")).map(|(total, free)| total.saturating_sub(free));
    (used, swap_total, swap_used)
}

/// The machine's disks as /sys/block lists them: their counters in /proc/diskstats already hold
/// their partitions'. Loop and RAM devices are not disks; device-mapper and software RAID devices
/// sit on top of disks counted already.
fn whole_disks() -> Vec<String> {
    std::fs::read_dir("/sys/block")
        .map(|entries| entries.flatten().filter_map(|e| e.file_name().to_str().map(str::to_string)).filter(|n| counted_disk(n)).collect())
        .unwrap_or_default()
}

fn counted_disk(name: &str) -> bool {
    !["loop", "ram", "zram", "dm-", "md"].iter().any(|prefix| name.starts_with(prefix))
}

/// Bytes read and written by `disks`, from /proc/diskstats (sectors of 512 bytes).
fn disk_counters(diskstats: &str, disks: &[String]) -> (u64, u64) {
    let mut read = 0u64;
    let mut written = 0u64;
    for line in diskstats.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || !disks.iter().any(|d| d == fields[2]) {
            continue;
        }
        read = read.saturating_add(fields[5].parse::<u64>().unwrap_or(0).saturating_mul(512));
        written = written.saturating_add(fields[9].parse::<u64>().unwrap_or(0).saturating_mul(512));
    }
    (read, written)
}

/// (name, user + system CPU ticks, resident pages) from a /proc/PID/stat line. The name sits in
/// parentheses and may itself hold spaces and parentheses.
fn process_from(stat: &str) -> Option<(String, u64, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    // After the name: state(0) ppid(1) ... utime(11) stime(12) ... rss(21).
    let utime: u64 = rest.get(11)?.parse().ok()?;
    let stime: u64 = rest.get(12)?.parse().ok()?;
    let rss: i64 = rest.get(21)?.parse().ok()?;
    Some((name, utime + stime, rss.max(0) as u64))
}

/// The `each` busiest by CPU and the `each` largest by memory, without repeats, busiest first.
fn top_processes(mut all: Vec<Proc>, each: usize) -> Vec<Proc> {
    all.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct).then(b.mem.cmp(&a.mem)));
    let mut out: Vec<Proc> = all.iter().take(each).cloned().collect();
    all.sort_by(|a, b| b.mem.cmp(&a.mem));
    for p in all.into_iter().take(each) {
        if !out.iter().any(|o| o.pid == p.pid) {
            out.push(p);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn page_size() -> u64 {
    // SAFETY: sysconf only reads a system constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 { size as u64 } else { 4096 }
}

#[cfg(target_os = "linux")]
fn clock_ticks() -> f64 {
    // SAFETY: sysconf only reads a system constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as f64 } else { 100.0 }
}

#[cfg(not(target_os = "linux"))]
fn page_size() -> u64 {
    4096
}

#[cfg(not(target_os = "linux"))]
fn clock_ticks() -> f64 {
    100.0
}

fn memory_from(meminfo: &str) -> Option<(f64, u64)> {
    let field = |name: &str| {
        meminfo.lines().find_map(|line| {
            line.strip_prefix(name)?
                .trim_start_matches(':')
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    };
    let total = field("MemTotal")?;
    let available = field("MemAvailable")?;
    (total > 0).then(|| {
        (
            total.saturating_sub(available) as f64 * 100.0 / total as f64,
            total * 1024,
        )
    })
}

/// Received and sent bytes summed over every interface except loopback.
fn network_counters(dev: &str) -> (u64, u64) {
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in dev.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        if name.trim() == "lo" {
            continue;
        }
        let values: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        if values.len() >= 9 {
            rx = rx.saturating_add(values[0]);
            tx = tx.saturating_add(values[8]);
        }
    }
    (rx, tx)
}

/// (percent used, total bytes, used bytes) of the root file system.
#[cfg(target_os = "linux")]
fn disk() -> Option<(f64, u64, u64)> {
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let path = c"/";
    // SAFETY: `path` is a valid NUL-terminated string and `stat` is a writable statvfs.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let block = stat.f_frsize as u64;
    let total = stat.f_blocks as u64 * block;
    let free = stat.f_bavail as u64 * block;
    let used = total.saturating_sub(stat.f_bfree as u64 * block);
    let usable = used + free;
    (usable > 0).then(|| (used as f64 * 100.0 / usable as f64, total, used))
}

#[cfg(not(target_os = "linux"))]
fn disk() -> Option<(f64, u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn cpu_counters_leave_out_idle_and_iowait() {
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(cpu_counters(stat), Some((150, 1000)));
        assert_eq!(cpu_counters("intr 1 2"), None);
    }

    #[test]
    fn memory_in_use_is_total_minus_available() {
        let meminfo = "MemTotal:       1000 kB\nMemFree:         100 kB\nMemAvailable:    250 kB\n";
        let (percent, total) = memory_from(meminfo).unwrap();
        assert!((percent - 75.0).abs() < 1e-9);
        assert_eq!(total, 1_024_000);
    }

    #[test]
    fn monitor_figures_are_read_from_proc() {
        let stat = "cpu  100 0 50 800 40 0 0 10 0 0\ncpu0 60 0 20 400 20 0 0 0\ncpu1 40 0 30 400 20 0 0 10\nintr 5\n";
        assert_eq!(core_counters(stat), vec![(80, 500), (80, 500)]);
        assert_eq!(wait_counters(stat), Some((40, 10, 1000)));
        assert_eq!(load_from("0.38 0.35 0.36 2/180 4242\n"), Some([0.38, 0.35, 0.36]));
        assert_eq!(load_from("x"), None);
        let meminfo = "MemTotal: 2000 kB\nMemFree: 100 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 900 kB\n";
        assert_eq!(memory_detail(meminfo), (Some(1_536_000), Some(1_024_000), Some(102_400)));
        // A machine without swap has a total of 0; one with no swap lines has none.
        assert_eq!(memory_detail("MemTotal: 10 kB\nMemAvailable: 5 kB\n").1, None);
        let diskstats = "   8       0 sda 100 0 2000 0 50 0 4000 0 0 0 0\n   8       1 sda1 90 0 1800 0 40 0 3000 0 0 0 0\n 253       0 dm-0 1 0 99 0 1 0 99 0 0 0 0\n";
        assert_eq!(disk_counters(diskstats, &["sda".to_string()]), (2000 * 512, 4000 * 512));
        assert!(counted_disk("sda") && counted_disk("nvme0n1") && counted_disk("vda"));
        assert!(!counted_disk("loop3") && !counted_disk("dm-0") && !counted_disk("md127") && !counted_disk("zram0"));
        // The name may hold spaces and parentheses.
        let line = "4242 (tokio (rt) 1) S 1 4242 4242 0 -1 4194560 100 0 0 0 30 12 0 0 20 0 9 0 100 123456789 2500 18446744073709551615";
        assert_eq!(process_from(line), Some(("tokio (rt) 1".to_string(), 42, 2500)));
        assert_eq!(process_from("garbage"), None);
    }

    /// On a real Linux machine: two samples give every monitor figure.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_sample_has_the_monitor_figures() {
        let mut sampler = HostSampler::default();
        sampler.sample();
        // Some work for this process to show.
        let started = Instant::now();
        let mut spin = 0u64;
        while started.elapsed() < std::time::Duration::from_millis(300) {
            spin = spin.wrapping_add(std::hint::black_box(1));
        }
        assert!(spin > 0);
        let host = sampler.sample();
        let load = host.load.expect("load average");
        assert!(load.iter().all(|l| *l >= 0.0));
        assert_eq!(host.core_pct.len(), std::fs::read_to_string("/proc/stat").unwrap().lines().filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit)).count());
        assert!(host.core_pct.iter().all(|c| (0.0..=100.0).contains(c)));
        assert!(host.iowait_pct.is_some() && host.steal_pct.is_some());
        assert!(host.mem_used.is_some_and(|u| u > 0 && u <= host.mem_total.unwrap()));
        assert!(host.swap_total.is_some());
        assert!(host.disk_read_bps.is_some() && host.disk_write_bps.is_some());
        let me = std::process::id();
        let mine = host.procs.iter().find(|p| p.pid == me).expect("this busy test process is listed");
        assert!(mine.cpu_pct > 0.0 && mine.mem > 0, "{mine:?}");
        assert!(host.procs.len() <= 2 * PROCS_EACH);
    }

    #[test]
    fn the_process_list_holds_the_busiest_and_the_largest_once() {
        let p = |pid, cpu_pct, mem| Proc { pid, name: format!("p{pid}"), cpu_pct, mem };
        let all = vec![p(1, 50.0, 10), p(2, 1.0, 900), p(3, 30.0, 800), p(4, 0.0, 5), p(5, 20.0, 1)];
        let top: Vec<u32> = top_processes(all, 2).iter().map(|p| p.pid).collect();
        assert_eq!(top, vec![1, 3, 2], "busiest two, then the largest not listed yet");
    }

    #[test]
    fn loopback_traffic_is_not_counted() {
        let dev = "Inter-|   Receive\n face |bytes\n    lo: 500 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n  eth1: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n";
        assert_eq!(network_counters(dev), (1010, 2020));
    }
}
