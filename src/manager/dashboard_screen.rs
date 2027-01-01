//! Tools → Web dashboard: set up the optional browser dashboard on this server, run and manage
//! it, or join this server to a dashboard on another server.
#[cfg(not(feature = "dashboard"))]
use super::ui;

#[cfg(not(feature = "dashboard"))]
pub(super) fn screen() -> anyhow::Result<()> {
    ui::banner("Web dashboard");
    ui::info("This build of EZTunnel has no web dashboard (it was built without the dashboard feature).");
    ui::pause();
    Ok(())
}

#[cfg(not(feature = "dashboard"))]
pub(super) fn on_uninstall() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(feature = "dashboard")]
pub(super) use with_dashboard::{on_uninstall, screen};

#[cfg(feature = "dashboard")]
mod with_dashboard {
    use crate::manager::ui;
    use crate::dashboard::{self, Summary};
    use anyhow::{Context, Result};
    use std::path::Path;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Step {
        SetUp,
        Reinstall,
        Start,
        Stop,
        Restart,
        Password,
        Port,
        Domain,
        IpCertificate,
        SelfSigned,
        Log,
        Remove,
        Join,
        Watch,
        AgentRestart,
        Leave,
        Pause,
        Resume,
    }

    /// A domain name a certificate can name: labels of letters, digits and hyphens, at least one dot.
    fn check_domain(text: &str) -> std::result::Result<(), String> {
        let text = text.trim_end_matches('.');
        if text.parse::<std::net::IpAddr>().is_ok() {
            return Err("that is an IP address; type a domain, or use the IP option".to_string());
        }
        let labels: Vec<&str> = text.split('.').collect();
        let fine = text.len() <= 253
            && labels.len() >= 2
            && labels.iter().all(|label| {
                (1..=63).contains(&label.len())
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
            && labels.last().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
        if fine { Ok(()) } else { Err("type a domain such as panel.example.com".to_string()) }
    }

    /// Whether the domain points to this server, said before Let's Encrypt is asked (a domain that
    /// points elsewhere fails there after a minute, with a less clear error).
    fn dns_warning(domain: &str) -> Option<String> {
        use std::net::ToSocketAddrs;
        let found: Vec<std::net::IpAddr> = match (domain, 80).to_socket_addrs() {
            Ok(addresses) => addresses.map(|a| a.ip()).collect(),
            Err(_) => return Some(format!("{domain} does not resolve yet. Add its DNS record and wait a few minutes.")),
        };
        let own: Vec<std::net::IpAddr> = crate::manager::local_ip()
            .and_then(|ip| ip.parse().ok())
            .into_iter()
            .chain(crate::manager::local_ip6().map(std::net::IpAddr::V6))
            .collect();
        if own.is_empty() || found.iter().any(|ip| own.contains(ip)) {
            return None;
        }
        let list: Vec<String> = found.iter().map(ToString::to_string).collect();
        Some(format!("{domain} points to {} , not to this server ({}). Behind a CDN proxy this check fails; turn the proxy off for the domain first.",
            list.join(", "), own.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")))
    }

    fn state_dir() -> &'static Path {
        Path::new(dashboard::DEFAULT_STATE_DIR)
    }

    /// The steps that fit the state of this server, in the order shown.
    fn steps(s: &Summary) -> Vec<(Step, &'static str)> {
        let mut steps = Vec::new();
        if !s.set_up {
            steps.push((Step::SetUp, "Set up the web dashboard on this server"));
        } else if !s.service_installed {
            steps.push((Step::Reinstall, "Run the dashboard again with its earlier settings"));
        } else {
            if s.running {
                steps.push((Step::Restart, "Restart the dashboard"));
                steps.push((Step::Stop, "Stop the dashboard"));
            } else {
                steps.push((Step::Start, "Start the dashboard"));
            }
            steps.push((Step::Password, "Reset the password (signs every browser out)"));
            steps.push((Step::Port, "Change the port"));
            steps.push((Step::Domain, "Use my domain (https://your-domain, trusted certificate)"));
            steps.push((Step::IpCertificate, "Trusted certificate for this server's IP (no domain needed)"));
            if s.certificate != "self-signed" {
                steps.push((Step::SelfSigned, "Go back to the self-signed certificate (browser warning)"));
            }
            steps.push((Step::Log, "Show the dashboard's recent log"));
        }
        if s.set_up {
            steps.push((Step::Remove, "Remove the dashboard from this server"));
        }
        let joined = s.dashboards.len();
        if joined == 0 {
            if !s.set_up {
                steps.push((Step::Join, "Join this server to a dashboard on another server"));
            }
            return steps;
        }
        if joined < dashboard::MOST_DASHBOARDS {
            steps.push((Step::Join, "Join another dashboard too (the ones it has stay)"));
        }
        steps.push((Step::Watch, "Watch live dashboard connections"));
        steps.push((Step::AgentRestart, "Restart the agent"));
        if s.dashboards.iter().any(|d| !d.paused) && joined > 1 {
            steps.push((Step::Pause, "Pause one dashboard (stop connecting to it for now)"));
        }
        if s.dashboards.iter().any(|d| d.paused) {
            steps.push((Step::Resume, "Resume a paused dashboard"));
        }
        steps.push((
            Step::Leave,
            if joined == 1 { "Leave the dashboard (tunnels keep running)" } else { "Leave one dashboard (tunnels keep running)" },
        ));
        steps
    }

    fn show(s: &Summary) {
        if s.set_up {
            let state = match (s.service_installed, s.running) {
                (_, true) => "running".to_string(),
                (true, false) => "stopped".to_string(),
                (false, false) => "removed (its settings are kept)".to_string(),
            };
            ui::info(&format!("Dashboard: {state}"));
            ui::info(&format!("Address: {}", ui::accent(&s.url)));
            ui::info(&format!("Certificate: {}", s.certificate));
        } else {
            ui::info("Dashboard: not set up on this server");
            ui::note(
                "The web dashboard is optional. It runs on one server (usually the Iran server), shows every
tunnel live and lets you create, edit, start and stop tunnels on all your servers from a browser.",
            );
        }
        if s.dashboards.is_empty() {
            if !s.set_up {
                ui::note("Agent: not joined. To manage this server from a dashboard elsewhere, join it with the code that dashboard shows.");
            }
        } else {
            ui::info(&format!(
                "Agent: {} ({})",
                dashboard::agent_title(&s.dashboards),
                if s.agent_running { "running" } else { "stopped" }
            ));
            for joined in &s.dashboards {
                if s.dashboards.len() > 1 {
                    ui::info(&format!("  {}  {}", ui::accent(&joined.address), ui::dim(&format!("id {}", joined.id))));
                }
                let lines = dashboard::agent_joined_lines(joined);
                for line in lines.iter().take(2) {
                    ui::note(&format!("    {line}"));
                }
                if lines.len() > 2 { ui::note("    Open Watch live dashboard connections for details."); }
            }
            if s.dashboards.len() > 1 {
                ui::note("Every dashboard here manages all of this server's tunnels.");
            }
        }
        eprintln!();
    }

    pub fn screen() -> Result<()> {
        loop {
            ui::banner("Web dashboard");
            let summary = dashboard::summary(state_dir());
            show(&summary);
            let steps = steps(&summary);
            let mut items: Vec<String> = steps.iter().map(|(_, label)| label.to_string()).collect();
            items.push(ui::dim("← Back"));
            let Some(step) = ui::choose("Web dashboard", &items, 0)?.and_then(|i| steps.get(i).map(|(s, _)| *s)) else {
                return Ok(());
            };
            if let Err(error) = run(step, &summary) {
                if ui::is_back(&error) {
                    continue;
                }
                ui::fail(&format!("{error:#}"));
            }
            if step != Step::Watch { ui::pause(); }
        }
    }

    /// Part of uninstalling EZTunnel: removes the dashboard's service (its data only if asked) and
    /// leaves the dashboard this server is joined to.
    pub fn on_uninstall() -> Result<()> {
        let s = dashboard::summary(state_dir());
        if s.set_up || s.service_installed {
            let delete = ui::confirm("Also delete the web dashboard's settings, history and backups?", false)?;
            dashboard::remove(state_dir(), delete)?;
        }
        if !s.dashboards.is_empty() {
            dashboard::agent_leave(Path::new(dashboard::AGENT_DIR), None, true)?;
        }
        Ok(())
    }

    /// Runs this program with `args`, on the terminal, for the steps that talk to the network.
    fn run_self(args: &[&str]) -> Result<()> {
        let program = std::env::current_exe()?;
        let status = ui::with_interrupt_for_children(|| std::process::Command::new(program).args(args).status())
            .context("start eztunnel")?;
        anyhow::ensure!(status.success(), "it did not finish (see above)");
        Ok(())
    }

    fn ask_port() -> Result<u16> {
        let text = ui::ask("Port (1024 to 65535)", None, |text: &String| match text.trim().parse::<u16>() {
            Ok(port) if port >= 1024 && crate::manager::service::port_busy(port, "tcp") => {
                Err(format!("port {port} is already in use on this server; choose another"))
            }
            Ok(port) if port >= 1024 => Ok(()),
            _ => Err("enter a port from 1024 to 65535".to_string()),
        })?;
        Ok(text.trim().parse()?)
    }

    fn run(step: Step, s: &Summary) -> Result<()> {
        match step {
            Step::SetUp => {
                let choices = ["A random port (recommended: harder to find)", "A port I choose"].map(str::to_string);
                let port = match ui::choose_required("Which port should the dashboard use?", &choices, 0)? {
                    0 => None,
                    _ => Some(ask_port()?),
                };
                dashboard::setup(state_dir(), port, true)?;
                ui::note(
                    "Open the address in a browser and sign in with the password above. The browser warns once
about the self-signed certificate; a Let's Encrypt certificate (on this screen) removes the warning.
Add your other servers on the dashboard's Servers page.",
                );
            }
            Step::Reinstall => dashboard::setup(state_dir(), None, true)?,
            Step::Start => {
                dashboard::service_start()?;
                ui::ok("The dashboard runs.");
            }
            Step::Stop => {
                if ui::confirm("Stop the dashboard? Tunnels keep running; it starts again at the next boot.", true)? {
                    dashboard::service_stop()?;
                    ui::ok("The dashboard is stopped.");
                }
            }
            Step::Restart => {
                dashboard::service_restart()?;
                ui::ok("The dashboard restarted.");
            }
            Step::Password => {
                if ui::confirm("Make a new random password? The old one stops working.", true)? {
                    dashboard::reset_password(state_dir())?;
                }
            }
            Step::Port => dashboard::set_port(state_dir(), ask_port()?)?,
            Step::Domain => {
                ui::note(
                    "Point your domain (an A record, or AAAA for IPv6) to this server first. Then type it here:
the dashboard gets a trusted Let's Encrypt certificate for it and opens at https://your-domain:port.
Let's Encrypt checks this server over port 80 for about a minute, so port 80 must be free and open
(a web server there can pass the check on: see docs/dashboard.md).
The certificate renews by itself.",
                );
                let current = s.url.trim_start_matches("https://").rsplit_once(':').map(|(host, _)| host.trim_matches(['[', ']']).to_string())
                    .filter(|host| host.parse::<std::net::IpAddr>().is_err());
                let domain = ui::ask("Your domain (for example panel.example.com)", current.as_deref(), |text: &String| check_domain(text.trim()))?;
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if let Some(warning) = dns_warning(&domain) {
                    ui::warn(&warning);
                    if !ui::confirm("Ask for the certificate anyway?", false)? {
                        return Ok(());
                    }
                }
                run_self(&["dashboard", "certificate", "--lets-encrypt", "--address", &domain])?;
            }
            Step::IpCertificate => {
                let Some(ip) = crate::manager::local_ip() else {
                    ui::fail("This server's public IP address could not be found; use your domain instead.");
                    return Ok(());
                };
                ui::note(&format!(
                    "The dashboard gets a trusted Let's Encrypt certificate for {ip}, so browsers open
https://{ip} without a warning. Certificates for an IP last about six days and renew by themselves.
Let's Encrypt checks this server over port 80 for about a minute, so port 80 must be free and open
(a web server there can pass the check on: see docs/dashboard.md)."
                ));
                if !ui::confirm(&format!("Get a certificate for {ip}?"), true)? {
                    return Ok(());
                }
                run_self(&["dashboard", "certificate", "--lets-encrypt", "--address", &ip])?;
            }
            Step::SelfSigned => run_self(&["dashboard", "certificate", "--self-signed"])?,
            Step::Log => {
                let _ = std::process::Command::new("journalctl")
                    .args(["-u", dashboard::DASHBOARD_UNIT, "-n", "40", "--no-pager", "-o", "short-iso"])
                    .status();
            }
            Step::Remove => {
                if !ui::confirm("Remove the dashboard from this server? Tunnels keep running.", false)? {
                    return Ok(());
                }
                let delete = ui::confirm(
                    "Also delete its settings, history and backups? (No keeps them for a later setup.)",
                    false,
                )?;
                dashboard::remove(state_dir(), delete)?;
            }
            Step::Join => {
                ui::note("Servers → Easy connect → Create a join command. Paste only the ezj1-… code below.");
                let code = ui::paste("Join code", |text: &String| {
                    dashboard::join_preview(text.trim()).map(|_| ()).map_err(|e| e.to_string())
                }, |text| dashboard::join_preview(text.trim()).unwrap_or_default())?;
                run_self(&["agent", "join", code.trim()])?;
            }
            Step::Watch => run_self(&["agent", "status", "--watch"])?,
            Step::AgentRestart => {
                dashboard::agent_restart()?;
                ui::ok("The agent restarted.");
            }
            Step::Leave => {
                let Some(joined) = pick(s, "Leave which dashboard?", |_| true)? else { return Ok(()) };
                if ui::confirm(&format!("Leave the dashboard at {}? It stops managing this server; tunnels keep running.", joined.address), false)? {
                    let id = (s.dashboards.len() > 1).then_some(joined.id.as_str());
                    dashboard::agent_leave(Path::new(dashboard::AGENT_DIR), id, false)?;
                }
            }
            Step::Pause => {
                let Some(joined) = pick(s, "Pause which dashboard?", |d| !d.paused)? else { return Ok(()) };
                dashboard::agent_pause(Path::new(dashboard::AGENT_DIR), &joined.id, true)?;
            }
            Step::Resume => {
                let Some(joined) = pick(s, "Resume which dashboard?", |d| d.paused)? else { return Ok(()) };
                dashboard::agent_pause(Path::new(dashboard::AGENT_DIR), &joined.id, false)?;
            }
        }
        Ok(())
    }

    /// One of the joined dashboards that `fits`: the only one at once, or chosen from a list.
    fn pick<'a>(
        s: &'a Summary,
        prompt: &str,
        fits: impl Fn(&dashboard::JoinedDashboard) -> bool,
    ) -> Result<Option<&'a dashboard::JoinedDashboard>> {
        let fitting: Vec<&dashboard::JoinedDashboard> = s.dashboards.iter().filter(|d| fits(d)).collect();
        if fitting.len() <= 1 {
            return Ok(fitting.first().copied());
        }
        let rows: Vec<String> = fitting
            .iter()
            .map(|d| format!("{:<28} {}", d.address, ui::dim(&format!("id {}", d.id))))
            .collect();
        Ok(ui::choose(prompt, &rows, 0)?.map(|i| fitting[i]))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn summary(set_up: bool, service: bool, running: bool, joined: bool) -> Summary {
            Summary {
                set_up,
                service_installed: service,
                running,
                url: "https://203.0.113.10:40000".into(),
                certificate: "self-signed".into(),
                dashboards: if joined { vec![dashboard_at("198.51.100.20:40000", "a1b2c3d4e5", false)] } else { Vec::new() },
                agent_running: joined,
            }
        }

        fn dashboard_at(address: &str, id: &str, paused: bool) -> dashboard::JoinedDashboard {
            dashboard::JoinedDashboard { id: id.into(), address: address.into(), paused, state: None }
        }

        #[test]
        fn a_domain_is_checked_before_a_certificate_is_asked_for() {
            for good in ["panel.example.com", "a-b.example.co.uk", "panel.example.com.", "x1.example.org"] {
                assert!(check_domain(good).is_ok(), "{good}");
            }
            for bad in ["", "localhost", "203.0.113.10", "2001:db8::1", "-a.example.com", "a..example.com", "panel example.com", "exa_mple.com", "example.123"] {
                assert!(check_domain(bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn each_state_offers_only_the_steps_that_fit_it() {
            let only = |s: &Summary| steps(s).into_iter().map(|(step, _)| step).collect::<Vec<_>>();
            assert_eq!(only(&summary(false, false, false, false)), [Step::SetUp, Step::Join]);
            assert_eq!(only(&summary(false, false, false, true)), [Step::SetUp, Step::Join, Step::Watch, Step::AgentRestart, Step::Leave]);
            // Two dashboards, one paused: join a third, pause the other, resume the paused one.
            let mut two = summary(false, false, false, true);
            two.dashboards.push(dashboard_at("198.51.100.30:40000", "f0e1d2c3b4", true));
            assert_eq!(only(&two), [Step::SetUp, Step::Join, Step::Watch, Step::AgentRestart, Step::Pause, Step::Resume, Step::Leave]);
            // A server running its own dashboard can still join others, once it is joined to one.
            assert!(only(&summary(true, true, true, true)).contains(&Step::Join));
            assert!(!only(&summary(true, true, true, false)).contains(&Step::Join));
            assert_eq!(only(&summary(true, false, false, false)), [Step::Reinstall, Step::Remove]);
            let running = only(&summary(true, true, true, false));
            assert_eq!(running[..2], [Step::Restart, Step::Stop]);
            assert!(running.contains(&Step::Password) && running.contains(&Step::Port));
            assert!(running.contains(&Step::Domain) && running.contains(&Step::IpCertificate), "a domain and the IP are both offered");
            assert!(!running.contains(&Step::SelfSigned) && !running.contains(&Step::Join));
            assert_eq!(only(&summary(true, true, false, false))[0], Step::Start);
        }
    }
}
