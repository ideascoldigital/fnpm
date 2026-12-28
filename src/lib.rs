pub mod adapt;
pub mod adapter;
pub mod affected;
pub mod agent_hook;
pub mod ai_review;
pub mod ast_analyzer;
pub mod ast_debug;
pub mod ast_security_analyzer;
pub mod config;
pub mod exec_intercept;
pub mod lockfile_diff;
pub mod mcp;
pub mod nx_workspace;
pub mod output;
pub mod package_manager;
pub mod package_managers;
pub mod release_age;
pub mod remote_cache;
pub mod report;
pub mod security;
pub mod self_update;
pub mod task_cache;
pub mod task_pipeline;
pub mod task_runner;
pub mod ui;
pub mod workspace;
pub mod workspace_audit;
pub mod workspace_deps;

pub use ast_analyzer::{
    AnalysisReport, DockerfileAnalyzer, JsAnalyzer, PackageJsonAnalyzer, YamlAnalyzer,
};
pub use config::Config;
pub use package_manager::{create_package_manager, LockFileManager, PackageManager};
pub use package_managers::*;
pub use security::{PackageAudit, RiskLevel, SecurityScanner};
