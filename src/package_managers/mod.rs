mod bun;
mod deno;
mod npm;
mod pnpm;
mod yarn;

pub use bun::BunManager;
pub use deno::DenoManager;
pub use npm::NpmManager;
pub use pnpm::PnpmManager;
pub use yarn::YarnManager;

/// The executable fnpm runs for `manager` (`npm`, `yarn`, `pnpm`, `bun`, `deno`),
/// resolved the same way the wrappers resolve it.
pub fn binary_for(manager: &str) -> anyhow::Result<String> {
    match manager {
        "npm" => {
            let path = NpmManager::get_real_npm_path();
            // On Windows npm is `npm.cmd`, which `Command` does not find by
            // the bare name the resolver falls back to.
            if cfg!(windows) && path == "npm" {
                Ok("npm.cmd".to_string())
            } else {
                Ok(path)
            }
        }
        "yarn" => YarnManager::get_binary(),
        "pnpm" => PnpmManager::get_binary(),
        "bun" => BunManager::get_binary(),
        "deno" => DenoManager::get_binary(),
        other => Err(anyhow::anyhow!("Unsupported package manager: {other}")),
    }
}
