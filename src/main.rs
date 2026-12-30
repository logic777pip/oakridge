#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod audit;
mod bus;
mod config;
mod guard;
mod llm;
mod loopctl;
mod plan;
mod rag;
mod scope;
mod util;

fn main() -> eframe::Result<()> {
    let _ = util::ensure_dirs();
    let _cfg = config::Config::load();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 840.0])
            .with_min_inner_size([960.0, 620.0])
            .with_title("oakridge — 编排层"),
        ..Default::default()
    };
    eframe::run_native(
        "oakridge",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
