use std::time::Instant;

/// Snapshot of relay-edge host resource utilization and recent relay throughput.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct EdgeTelemetrySnapshot {
    pub(crate) bandwidth_kbps: i64,
    pub(crate) bandwidth_mbps: i64,
    pub(crate) cpu_pct: Option<f64>,
    pub(crate) mem_used_mb: i64,
    pub(crate) mem_total_mb: i64,
    pub(crate) load_1m: Option<f64>,
}

/// Zero-dependency sampler for Linux `/proc` host metrics and sliding-window relay throughput.
pub(crate) struct EdgeTelemetrySampler {
    prev_bytes: u64,
    prev_instant: Instant,
    prev_cpu: Option<(u64, u64)>,
}

impl EdgeTelemetrySampler {
    pub(crate) fn new(initial_bytes: u64) -> Self {
        Self {
            prev_bytes: initial_bytes,
            prev_instant: Instant::now(),
            prev_cpu: read_linux_proc_stat_totals(),
        }
    }

    pub(crate) fn sample(&mut self, current_total_bytes: u64) -> EdgeTelemetrySnapshot {
        let now = Instant::now();
        let elapsed_secs = now.duration_since(self.prev_instant).as_secs_f64();
        let delta_bytes = current_total_bytes.saturating_sub(self.prev_bytes);
        self.prev_bytes = current_total_bytes;
        self.prev_instant = now;

        let (bandwidth_kbps, bandwidth_mbps) = compute_bandwidth(delta_bytes, elapsed_secs);

        let cur_cpu = read_linux_proc_stat_totals();
        let cpu_pct = match (self.prev_cpu, cur_cpu) {
            (Some(prev), Some(cur)) => compute_cpu_pct(prev, cur),
            _ => None,
        };
        if cur_cpu.is_some() {
            self.prev_cpu = cur_cpu;
        }

        let (mem_used_mb, mem_total_mb) = read_linux_meminfo_mb().unwrap_or((0, 0));
        let load_1m = read_linux_loadavg_1m();

        EdgeTelemetrySnapshot {
            bandwidth_kbps,
            bandwidth_mbps,
            cpu_pct,
            mem_used_mb,
            mem_total_mb,
            load_1m,
        }
    }
}

pub(crate) fn compute_bandwidth(delta_bytes: u64, elapsed_secs: f64) -> (i64, i64) {
    if delta_bytes == 0 || !elapsed_secs.is_finite() || elapsed_secs < 0.05 {
        return (0, 0);
    }
    let bits_per_sec = (delta_bytes as f64 * 8.0) / elapsed_secs;
    let kbps = (bits_per_sec / 1_000.0).round().max(0.0) as i64;
    let mbps = (bits_per_sec / 1_000_000.0).round().max(0.0) as i64;
    (kbps, mbps)
}

pub(crate) fn parse_proc_stat_cpu_totals(content: &str) -> Option<(u64, u64)> {
    let first_line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut vals = first_line
        .split_whitespace()
        .skip(1)
        .filter_map(|tok| tok.parse::<u64>().ok());
    let user = vals.next()?;
    let nice = vals.next()?;
    let system = vals.next()?;
    let idle = vals.next()?;
    let iowait = vals.next().unwrap_or(0);
    let irq = vals.next().unwrap_or(0);
    let softirq = vals.next().unwrap_or(0);
    let steal = vals.next().unwrap_or(0);
    let idle_all = idle.saturating_add(iowait);
    let total = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(idle_all)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    Some((total, idle_all))
}

pub(crate) fn compute_cpu_pct(prev: (u64, u64), cur: (u64, u64)) -> Option<f64> {
    let total_delta = cur.0.saturating_sub(prev.0);
    if total_delta == 0 {
        return None;
    }
    let idle_delta = cur.1.saturating_sub(prev.1).min(total_delta);
    let busy = total_delta - idle_delta;
    let pct = (busy as f64 / total_delta as f64) * 100.0;
    Some(((pct * 10.0).round() / 10.0).clamp(0.0, 100.0))
}

pub(crate) fn parse_proc_meminfo_mb(content: &str) -> Option<(i64, i64)> {
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut free_kb: u64 = 0;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let kb = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok());
        let Some(kb) = kb else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kb = Some(kb),
            "MemAvailable" => avail_kb = Some(kb),
            "MemFree" => free_kb = kb,
            "Buffers" => buffers_kb = kb,
            "Cached" => cached_kb = kb,
            _ => {}
        }
    }

    let total = total_kb?;
    if total == 0 {
        return None;
    }
    let available = avail_kb
        .unwrap_or_else(|| free_kb.saturating_add(buffers_kb).saturating_add(cached_kb))
        .min(total);
    let used = total.saturating_sub(available);
    Some(((used / 1024) as i64, (total / 1024) as i64))
}

pub(crate) fn parse_proc_loadavg_1m(content: &str) -> Option<f64> {
    let val = content.split_whitespace().next()?.parse::<f64>().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some((val * 100.0).round() / 100.0)
    } else {
        None
    }
}

fn read_linux_proc_stat_totals() -> Option<(u64, u64)> {
    let content = std::fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_cpu_totals(&content)
}

fn read_linux_meminfo_mb() -> Option<(i64, i64)> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo_mb(&content)
}

fn read_linux_loadavg_1m() -> Option<f64> {
    let content = std::fs::read_to_string("/proc/loadavg").ok()?;
    parse_proc_loadavg_1m(&content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_meminfo_loadavg_and_bandwidth_accurately() {
        let stat_a = "cpu  1000 0 200 8000 100 0 0 0 0 0\ncpu0 500 0 100 4000 50 0 0 0 0 0\n";
        let stat_b = "cpu  1250 0 300 8600 150 0 0 0 0 0\n";
        let prev = parse_proc_stat_cpu_totals(stat_a).unwrap();
        let cur = parse_proc_stat_cpu_totals(stat_b).unwrap();
        // total delta = 250+100+600+50 = 1000, idle delta = 650 => busy = 350 => 35.0%
        assert_eq!(compute_cpu_pct(prev, cur), Some(35.0));

        let mem = "MemTotal:        1048576 kB\nMemFree:          102400 kB\nMemAvailable:     786432 kB\n";
        assert_eq!(parse_proc_meminfo_mb(mem), Some((256, 1024)));

        let mem_legacy = "MemTotal:        2097152 kB\nMemFree:          524288 kB\nBuffers:          131072 kB\nCached:           393216 kB\n";
        assert_eq!(parse_proc_meminfo_mb(mem_legacy), Some((1024, 2048)));

        assert_eq!(parse_proc_loadavg_1m("0.42 0.35 0.28 1/128 4567\n"), Some(0.42));
        assert_eq!(parse_proc_loadavg_1m("bad"), None);

        // 30 MiB in 30s = 1 MiB/s = 1,048,576 B/s = 8,388.608 kbps -> 8389 kbps, 8 Mbps
        let (kbps, mbps) = compute_bandwidth(30 * 1024 * 1024, 30.0);
        assert_eq!(kbps, 8389);
        assert_eq!(mbps, 8);
        assert_eq!(compute_bandwidth(0, 30.0), (0, 0));
    }
}
