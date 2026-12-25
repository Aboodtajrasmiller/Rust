use crate::collector::{CollectorMetrics, CollectorRegistry};
use crate::models::{AgentRecord, IncidentCase, SecurityAlert, Severity};
use crate::storage::{agents_repo, alerts_repo, events_repo, incidents_repo, Database};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs},
    Terminal,
};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Alerts,
    Incidents,
    Collectors,
    Agents,
}

impl ActiveTab {
    fn index(self) -> usize {
        match self {
            ActiveTab::Alerts => 0,
            ActiveTab::Incidents => 1,
            ActiveTab::Collectors => 2,
            ActiveTab::Agents => 3,
        }
    }

    fn next(self) -> Self {
        match self {
            ActiveTab::Alerts => ActiveTab::Incidents,
            ActiveTab::Incidents => ActiveTab::Collectors,
            ActiveTab::Collectors => ActiveTab::Agents,
            ActiveTab::Agents => ActiveTab::Alerts,
        }
    }
}

fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Cyan,
    }
}

pub async fn run_tui(
    db: Database,
    metrics: Arc<CollectorMetrics>,
    collectors: CollectorRegistry,
    start_time: Instant,
    shutdown_tx: watch::Sender<bool>,
) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut tab = ActiveTab::Alerts;
    let mut alert_state = TableState::default();
    let mut incident_state = TableState::default();
    let mut agent_state = TableState::default();
    let mut last_tick = Instant::now();

    let mut alerts: Vec<SecurityAlert> = Vec::new();
    let mut incidents: Vec<IncidentCase> = Vec::new();
    let mut agents: Vec<AgentRecord> = Vec::new();
    let mut total_events: u64 = 0;

    let res: anyhow::Result<()> = loop {
        if last_tick.elapsed() >= Duration::from_millis(500) {
            total_events = events_repo::count_events(&db).unwrap_or(0);
            alerts = alerts_repo::list_recent_alerts(&db, 100).unwrap_or_default();
            incidents = incidents_repo::list_incidents(&db).unwrap_or_default();
            agents =
                agents_repo::list_agents(&db, agents_repo::DEFAULT_STALE_AFTER_SECS).unwrap_or_default();
            last_tick = Instant::now();
        }
        let col_status = collectors.snapshot().await;
        let (ingested, dropped) = metrics.snapshot();
        let uptime_secs = start_time.elapsed().as_secs();
        let eps = ((ingested as f64 / uptime_secs.max(1) as f64) * 10.0).round() / 10.0;
        let open_inc = incidents
            .iter()
            .filter(|i| i.status.to_string() != "CLOSED")
            .count();
        let online_agents = agents
            .iter()
            .filter(|a| a.status.eq_ignore_ascii_case("ONLINE"))
            .count();

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(1),
                ])
                .split(f.area());

            let header_text = Line::from(vec![
                Span::styled(
                    format!(" RUST SENTINEL v{} ", env!("CARGO_PKG_VERSION")),
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  EPS: {:.1}  |  Events: {}  |  Alerts: {}  |  Incidents: {}  |  Agents: {}/{}  |  Dropped: {}  |  Up: {}s",
                    eps, total_events, alerts.len(), open_inc, online_agents, agents.len(), dropped, uptime_secs
                )),
            ]);
            f.render_widget(
                Paragraph::new(header_text).block(Block::default().borders(Borders::ALL).title("SOC Telemetry")),
                chunks[0],
            );

            let tabs = Tabs::new(vec!["Alerts", "Incidents", "Collectors", "Agents"])
                .block(Block::default().borders(Borders::ALL).title("Views"))
                .select(tab.index())
                .highlight_style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                );
            f.render_widget(tabs, chunks[1]);

            match tab {
                ActiveTab::Alerts => {
                    let rows = alerts.iter().map(|a| {
                        Row::new(vec![
                            Cell::from(a.id.unwrap_or(0).to_string()),
                            Cell::from(a.severity.to_string()).style(
                                Style::default()
                                    .fg(severity_color(a.severity))
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Cell::from(a.risk_score.to_string()),
                            Cell::from(a.mitre_id.clone()),
                            Cell::from(a.src_ip.clone().unwrap_or_else(|| "-".into())),
                            Cell::from(a.rule_name.clone()),
                            Cell::from(a.status.to_string()),
                        ])
                    });
                    let table = Table::new(
                        rows,
                        [
                            Constraint::Length(6),
                            Constraint::Length(10),
                            Constraint::Length(6),
                            Constraint::Length(10),
                            Constraint::Length(16),
                            Constraint::Min(24),
                            Constraint::Length(14),
                        ],
                    )
                    .header(
                        Row::new(vec!["ID", "Severity", "Risk", "MITRE", "Src IP", "Rule", "Status"])
                            .style(Style::default().add_modifier(Modifier::BOLD).fg(Color::White)),
                    )
                    .block(Block::default().borders(Borders::ALL).title("Recent Alerts"))
                    .highlight_style(Style::default().bg(Color::DarkGray));
                    f.render_stateful_widget(table, chunks[2], &mut alert_state);
                }
                ActiveTab::Incidents => {
                    let rows = incidents.iter().map(|i| {
                        Row::new(vec![
                            Cell::from(i.id.clone()),
                            Cell::from(i.severity.to_string()).style(
                                Style::default()
                                    .fg(severity_color(i.severity))
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Cell::from(i.status.to_string()),
                            Cell::from(i.alert_count.to_string()),
                            Cell::from(i.primary_actor_ip.clone().unwrap_or_else(|| "-".into())),
                            Cell::from(i.title.clone()),
                        ])
                    });
                    let table = Table::new(
                        rows,
                        [
                            Constraint::Length(18),
                            Constraint::Length(10),
                            Constraint::Length(14),
                            Constraint::Length(7),
                            Constraint::Length(16),
                            Constraint::Min(20),
                        ],
                    )
                    .header(
                        Row::new(vec!["ID", "Severity", "Status", "Alerts", "Actor IP", "Title"])
                            .style(Style::default().add_modifier(Modifier::BOLD).fg(Color::White)),
                    )
                    .block(Block::default().borders(Borders::ALL).title("Correlated Incidents"))
                    .highlight_style(Style::default().bg(Color::DarkGray));
                    f.render_stateful_widget(table, chunks[2], &mut incident_state);
                }
                ActiveTab::Collectors => {
                    let rows = col_status.iter().map(|c| {
                        let color = match c.state.as_str() {
                            "ACTIVE" => Color::Green,
                            "DISABLED" => Color::Yellow,
                            _ => Color::Red,
                        };
                        Row::new(vec![
                            Cell::from(c.name.clone()),
                            Cell::from(c.state.clone()).style(Style::default().fg(color)),
                            Cell::from(c.message.clone().unwrap_or_else(|| "-".into())),
                        ])
                    });
                    let table = Table::new(
                        rows,
                        [
                            Constraint::Length(28),
                            Constraint::Length(14),
                            Constraint::Min(24),
                        ],
                    )
                    .header(
                        Row::new(vec!["Collector", "State", "Details"])
                            .style(Style::default().add_modifier(Modifier::BOLD).fg(Color::White)),
                    )
                    .block(Block::default().borders(Borders::ALL).title("Collector Health"));
                    f.render_widget(table, chunks[2]);
                }
                ActiveTab::Agents => {
                    let rows = agents.iter().map(|a| {
                        let status_color = if a.status.eq_ignore_ascii_case("ONLINE") {
                            Color::Green
                        } else {
                            Color::Red
                        };
                        Row::new(vec![
                            Cell::from(a.agent_id.clone()),
                            Cell::from(a.hostname.clone()),
                            Cell::from(a.os_info.clone()),
                            Cell::from(a.ip_addr.clone()),
                            Cell::from(format!("{:.1}", a.eps)),
                            Cell::from(a.status.clone()).style(
                                Style::default()
                                    .fg(status_color)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Cell::from(a.last_seen.format("%H:%M:%S UTC").to_string()),
                        ])
                    });
                    let table = Table::new(
                        rows,
                        [
                            Constraint::Length(16),
                            Constraint::Length(22),
                            Constraint::Length(16),
                            Constraint::Length(15),
                            Constraint::Length(8),
                            Constraint::Length(10),
                            Constraint::Min(14),
                        ],
                    )
                    .header(
                        Row::new(vec![
                            "Agent ID", "Hostname", "OS", "IP", "EPS", "Status", "Last Seen",
                        ])
                        .style(Style::default().add_modifier(Modifier::BOLD).fg(Color::White)),
                    )
                    .block(Block::default().borders(Borders::ALL).title("Connected Agents"))
                    .highlight_style(Style::default().bg(Color::DarkGray));
                    f.render_stateful_widget(table, chunks[2], &mut agent_state);
                }
            }

            f.render_widget(
                Paragraph::new(" Keys: Tab = switch view | j/k or Up/Down = scroll | q/Esc = quit")
                    .style(Style::default().fg(Color::DarkGray)),
                chunks[3],
            );
        })?;

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => {
                            let _ = shutdown_tx.send(true);
                            break Ok(());
                        }
                        KeyCode::Tab => {
                            tab = tab.next();
                        }
                        KeyCode::Down | KeyCode::Char('j') => match tab {
                            ActiveTab::Alerts if !alerts.is_empty() => {
                                let i = alert_state
                                    .selected()
                                    .map(|idx| (idx + 1).min(alerts.len() - 1))
                                    .unwrap_or(0);
                                alert_state.select(Some(i));
                            }
                            ActiveTab::Incidents if !incidents.is_empty() => {
                                let i = incident_state
                                    .selected()
                                    .map(|idx| (idx + 1).min(incidents.len() - 1))
                                    .unwrap_or(0);
                                incident_state.select(Some(i));
                            }
                            ActiveTab::Agents if !agents.is_empty() => {
                                let i = agent_state
                                    .selected()
                                    .map(|idx| (idx + 1).min(agents.len() - 1))
                                    .unwrap_or(0);
                                agent_state.select(Some(i));
                            }
                            _ => {}
                        },
                        KeyCode::Up | KeyCode::Char('k') => match tab {
                            ActiveTab::Alerts if !alerts.is_empty() => {
                                let i = alert_state
                                    .selected()
                                    .map(|idx| idx.saturating_sub(1))
                                    .unwrap_or(0);
                                alert_state.select(Some(i));
                            }
                            ActiveTab::Incidents if !incidents.is_empty() => {
                                let i = incident_state
                                    .selected()
                                    .map(|idx| idx.saturating_sub(1))
                                    .unwrap_or(0);
                                incident_state.select(Some(i));
                            }
                            ActiveTab::Agents if !agents.is_empty() => {
                                let i = agent_state
                                    .selected()
                                    .map(|idx| idx.saturating_sub(1))
                                    .unwrap_or(0);
                                agent_state.select(Some(i));
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
            }
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}
