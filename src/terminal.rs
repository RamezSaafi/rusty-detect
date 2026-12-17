//! Colours, if the terminal has them.

use std::io::{IsTerminal, Write};
use std::sync::LazyLock;

/// Like `print!`, but ends the program quietly if nobody is reading, as in `... | head`.
macro_rules! out {
    ($($arg:tt)*) => { $crate::terminal::write(format_args!($($arg)*)) };
}

macro_rules! outln {
    () => { out!("\n") };
    ($($arg:tt)*) => { out!("{}\n", format_args!($($arg)*)) };
}

pub fn write(text: std::fmt::Arguments) {
    let mut stdout = std::io::stdout().lock();
    if stdout.write_fmt(text).and_then(|()| stdout.flush()).is_err() {
        std::process::exit(1);
    }
}

#[derive(Clone, Copy)]
pub enum Color {
    Bold = 1,
    RedBackground = 41,
    Red = 91,
    LightGreen = 92,
    Purple = 95,
}

pub fn paint(text: &str, color: Color) -> String {
    static ENABLED: LazyLock<bool> = LazyLock::new(|| {
        let is = |name, value| std::env::var(name).is_ok_and(|v| v == value);
        let set = |name| std::env::var(name).is_ok_and(|v| !v.is_empty());
        (std::io::stdout().is_terminal() && !is("CLICOLOR", "0") && !set("NO_COLOR"))
            || (set("CLICOLOR_FORCE") && !is("CLICOLOR_FORCE", "0"))
    });
    if *ENABLED {
        format!("\x1b[{}m{text}\x1b[0m", color as u8)
    } else {
        text.to_string()
    }
}

pub fn clear_screen() {
    if !std::io::stdout().is_terminal() {
        return;
    }
    // Besides clearing, `cls` gets older Windows consoles to understand colours.
    if cfg!(windows) && std::process::Command::new("cmd").args(["/c", "cls"]).status().is_ok() {
        return;
    }
    out!("\x1b[2J\x1b[H");
}
