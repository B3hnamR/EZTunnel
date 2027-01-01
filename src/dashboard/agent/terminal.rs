//! Connection progress shared by the interactive join command and the
//! read-only status viewer. Only transport metadata goes into these events.
use super::*;
use console::{Term, style, truncate_str};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct Event {
    route: Route,
    port: u16,
    phase: String,
    failed: bool,
}

impl Event {
    pub(super) fn new(route: Route, port: u16, phase: &str) -> Self {
        Self { route, port, phase: phase.into(), failed: false }
    }

    pub(super) fn update(route: Route, phase: &str) -> Self {
        Self::new(route, 0, phase)
    }

    pub(super) fn failed(f: &Failure) -> Self {
        let reason = match f.stage.as_str() {
            "probe" => "No two-way reply",
            "listen" => "Cannot bind port",
            _ if f.error.contains("refused") => "Connection refused",
            _ if f.error.contains("timed out") => "Timed out",
            "tls" => "TLS failed",
            "handshake" => "Handshake failed",
            _ => "No connection",
        };
        let mut event = Self::update(f.route, reason);
        event.failed = true;
        event
    }

    fn line(&self) -> String {
        let port = if self.port == 0 { "-".into() } else { self.port.to_string() };
        let direction = if self.route == Route::Reverse { "IN" } else { "OUT" };
        let route = if self.route == Route::Reverse { "TCP" } else { self.route.word() };
        format!("  {direction:<4} {:<10} {:>5}   {}", route.to_ascii_uppercase(), port, clean(&self.phase))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub(super) struct Activity(Vec<Event>);

impl Activity {
    pub(super) fn record(&mut self, mut event: Event) {
        if let Some(n) = self.0.iter().position(|e| e.route == event.route) {
            let old = self.0.remove(n);
            event.port = old.port;
        }
        self.0.push(event);
    }

    pub(super) fn lines(&self, seconds: u64) -> Vec<String> {
        let failed = self.0.iter().filter(|e| e.failed).count();
        let mut rows = vec![format!("Connecting  ·  {seconds}s  ·  {} tried  ·  {failed} failed", self.0.len()),
            "  DIR  TRANSPORT   PORT   PROGRESS".into()];
        // Prioritize pending attempts over the history of fast failures.
        let active = self.0.iter().filter(|e| !e.failed);
        let recent = self.0.iter().rev().filter(|e| e.failed);
        rows.extend(active.chain(recent).take(6).map(Event::line));
        rows
    }
}

struct Panel {
    term: Term,
    rows: usize,
}

impl Panel {
    fn new() -> Self {
        Self { term: Term::buffered_stdout(), rows: 0 }
    }

    fn draw(&mut self, lines: &[String]) -> Result<()> {
        let (h, w) = self.term.size();
        let width = usize::from(w.saturating_sub(1)).max(1);
        let count = lines.len().min(usize::from(h.saturating_sub(1)).max(1));
        self.term.clear_last_lines(self.rows)?;
        for line in lines.iter().take(count) {
            let row = truncate_str(line, width, "…");
            let color = if line.contains("DIR  TRANSPORT") {
                style(&row).dim()
            } else if line.contains("Verifying both") || line.contains("Waiting for heartbeat") {
                style(&row).cyan()
            } else if line.contains("Timed out") || line.contains("refused") || line.contains("No two-way reply") {
                style(&row).yellow()
            } else {
                style(&row)
            };
            self.term.write_line(&color.to_string())?;
        }
        self.rows = count;
        self.term.flush()?;
        Ok(())
    }
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub(super) async fn pair(code: &JoinCode, dir: &Path) -> Result<Added> {
    let mut panel = Panel::new();
    let tty = panel.term.is_term();
    let mode = match code.reverse {
        Some(r) if r.only => "Reverse · Dashboard → agent",
        Some(_) => "Auto · Both directions",
        None if code.discover_port.is_some() => "Auto · Learn the agent address on first connection",
        None => "Normal · Agent → dashboard",
    };
    println!("\n  {}  {}", style("Dashboard pairing").bold().cyan(), code.address());
    println!("  {mode}");
    if let Some(port) = code.discover_port.or_else(|| code.reverse.map(|r| r.endpoint.port())) {
        println!("  Agent listener  TCP {port}  ·  Allow the dashboard IP");
    }
    let activity = std::sync::Mutex::new(Activity::default());
    let start = std::time::Instant::now();
    let pairing = add(code, dir, |event| {
        let mut progress = activity.lock().unwrap();
        progress.record(event);
        if !tty && let Some(latest) = progress.0.last() {
            println!("[{:>4.1}s] {}", start.elapsed().as_secs_f32(), latest.line());
        }
    });
    tokio::pin!(pairing);
    let mut timer = tokio::time::interval(Duration::from_millis(150));
    let mut previous = Vec::new();
    loop {
        tokio::select! {
            result = &mut pairing => {
                if tty {
                    let progress = activity.lock().unwrap();
                    let lines = match (&result, progress.0.last()) {
                        (Ok(_), Some(last)) => vec![format!("  {}  ·  {:.1}s", style(last.line().trim()).green(), start.elapsed().as_secs_f32())],
                        _ => progress.0.iter().map(Event::line).collect(),
                    };
                    panel.draw(&lines)?;
                }
                return result;
            }
            _ = timer.tick(), if tty => {
                let rows = activity.lock().unwrap().lines(start.elapsed().as_secs());
                if rows != previous { panel.draw(&rows)?; previous = rows; }
            }
        }
    }
}

fn summary(state: &LinkState, now: u64) -> Vec<String> {
    let seconds = now.saturating_sub(state.since);
    if let Some(activity) = &state.activity { return activity.lines(seconds); }
    if state.connected {
        let route = if state.route == Some(Route::Reverse) {
            "Dashboard → agent  ·  TCP".into()
        } else {
            format!("Agent → dashboard  ·  {}", state.route.map_or("unknown", Route::word).to_ascii_uppercase())
        };
        let port = state.port.map(|p| format!("  ·  port {p}")).unwrap_or_default();
        return vec![format!("{}  ·  {route}{port}  ·  up {seconds}s", style("Online").green().bold())];
    }
    let mut lines = vec![format!("{}  ·  {seconds}s", style(if state.removed { "Removed" } else { "Offline" }).yellow())];
    if let Some(reason) = &state.ended { lines.push(clean(reason)); }
    if let Some(retry) = state.retry_at {
        lines.push(format!("Next round in {}s", retry.saturating_sub(now)));
    }
    for failure in state.failures.iter().rev().take(3) {
        let event = Event::failed(failure);
        lines.push(format!("{}  ·  {}", event.route.word().to_ascii_uppercase(), event.phase));
    }
    lines
}

pub(super) async fn wait_for_link(added: &Added) -> Result<()> {
    let mut panel = Panel::new();
    let started = std::time::Instant::now();
    loop {
        let state = read_state(&added.state);
        let mut rows = vec![format!("  {}  ·  {:.1}s", style("Verifying the persistent link").cyan(), started.elapsed().as_secs_f32())];
        if let Some(state) = state {
            rows.extend(summary(&state, super::super::now()).into_iter().map(|s| format!("  {s}")));
            if state.connected {
                panel.draw(&rows[1..])?;
                return Ok(());
            }
        }
        if started.elapsed() > Duration::from_secs(12) {
            rows[0] = "  Registered. Still waiting for a working agent connection.".into();
            rows.push(format!("  sudo eztunnel agent status --watch --id {}", added.id));
            return panel.draw(&rows);
        }
        panel.draw(&rows)?;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Follow the agent's local state files without opening any network connection.
pub async fn watch(dir: &Path, id: Option<&str>) -> Result<()> {
    let mut panel = Panel::new();
    let tty = panel.term.is_term();
    let mut previous = Vec::new();
    let mut timer = tokio::time::interval(Duration::from_millis(400));
    let mut exit = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            result = &mut exit => { result?; return Ok(()); }
            _ = timer.tick() => {}
        }
        let all = joined_all(dir);
        if all.is_empty() { return status(dir, id); }
        let selected = id.map(|prefix| find(&all, prefix)).transpose()?;
        let mut rows = vec![format!("  {}    Ctrl+C to return", style("Dashboard connections").bold().cyan())];
        for j in &all {
            if selected.is_some_and(|s| s.id != j.id) { continue; }
            rows.push(format!("  {}  ·  {}", style(clean(&j.address)).bold(), j.id));
            let detail = match (&j.state, j.paused) {
                (_, true) => vec!["Paused".into()],
                (Some(state), _) => summary(state, if tty { super::super::now() } else { state.since }),
                _ => vec![format!("Waiting for {UNIT} to report")],
            };
            rows.extend(detail.into_iter().map(|s| format!("    {s}")));
        }
        if rows == previous { continue; }
        if tty { panel.draw(&rows)?; } else { println!("{}", rows.join("\n")); }
        previous = rows;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_progress_keeps_ports_and_does_not_print_peer_errors() {
        let mut activity = Activity::default();
        activity.record(Event::new(Route::Reverse, 40821, "Waiting for dashboard"));
        activity.record(Event::update(Route::Reverse, "Authenticated"));
        activity.record(Event::new(Route::Kcp, 40123, "Connecting"));
        activity.record(Event::failed(&Failure { route: Route::Kcp, stage: "probe".into(), error: "private text".into(), at: 0 }));
        let text = activity.lines(3).join("\n");
        assert!(text.contains("40821") && text.contains("40123") && text.contains("No two-way reply"));
        assert!(text.contains("IN   TCP") && text.contains("OUT  KCP"));
        assert!(!text.contains("private text"));
        assert_eq!(activity.0.len(), 2);
        assert_eq!(clean("\x1bhello\n"), "hello");
    }
}
