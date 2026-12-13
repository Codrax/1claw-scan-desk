// no windows_subsystem attribute: the binary doubles as a CLI

mod api;
mod cli;
mod config;
mod triage;
#[cfg(feature = "gui")]
mod app;
#[cfg(feature = "gui")]
mod chart;
#[cfg(feature = "gui")]
mod theme;
#[cfg(feature = "gui")]
mod ui;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    #[cfg(feature = "gui")]
    {
        let opts = eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_title("Scan Desk")
                .with_app_id("scan-desk")
                .with_inner_size([1240.0, 780.0])
                .with_min_inner_size([1000.0, 600.0]),
            ..Default::default()
        };
        if let Err(e) = eframe::run_native("Scan Desk", opts, Box::new(|cc| Ok(Box::new(app::App::new(cc))))) {
            eprintln!("scan-desk: {e}");
            std::process::exit(1);
        }
    }
}
