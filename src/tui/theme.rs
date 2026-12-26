use ratatui::style::{Color, Modifier, Style};

pub const ACCENT: Color = Color::Cyan;
pub const ACCENT_SOFT: Color = Color::LightCyan;
pub const OK: Color = Color::Green;
pub const WARN: Color = Color::Yellow;
pub const DANGER: Color = Color::Red;
pub const MUTED: Color = Color::DarkGray;
pub const HIGHLIGHT_BG: Color = Color::Rgb(34, 48, 62);
pub const BADGE_BG: Color = Color::Rgb(28, 36, 46);
pub const GOLD: Color = Color::Rgb(245, 194, 66);

pub fn title_style() -> Style {
    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
}

pub fn border_focused() -> Style {
    Style::default().fg(ACCENT)
}

pub fn border_normal() -> Style {
    Style::default().fg(MUTED)
}

pub fn selected_row() -> Style {
    Style::default()
        .bg(HIGHLIGHT_BG)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
}

pub fn muted() -> Style {
    Style::default().fg(MUTED)
}

pub fn key_hint() -> Style {
    Style::default()
        .fg(ACCENT_SOFT)
        .add_modifier(Modifier::BOLD)
}

pub fn label() -> Style {
    Style::default().fg(MUTED).add_modifier(Modifier::BOLD)
}

pub fn ok() -> Style {
    Style::default().fg(OK).add_modifier(Modifier::BOLD)
}

pub fn warn() -> Style {
    Style::default().fg(WARN).add_modifier(Modifier::BOLD)
}

pub fn danger() -> Style {
    Style::default().fg(DANGER).add_modifier(Modifier::BOLD)
}

pub fn score_color(score: u8) -> Color {
    if score >= 80 {
        OK
    } else if score >= 55 {
        WARN
    } else {
        DANGER
    }
}
