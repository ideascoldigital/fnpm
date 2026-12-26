use assert_cmd::Command;
use predicates::prelude::*;
use serial_test::serial;
use std::fs;
use tempfile::TempDir;

fn get_fnpm_command() -> Command {
    // Cargo sets CARGO_BIN_EXE_<name> for integration tests. Guessing the path
    // from current_exe() breaks with cargo's newer build-dir layout, where test
    // binaries no longer live in target/<profile>/deps.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fnpm"));
    cmd.env("FNPM_TEST_MODE", "1");
    cmd
}

#[test]
#[serial]
fn test_setup_creates_hooks() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success()
        .stdout(predicate::str::contains("FNPM hooks created successfully"));

    // Check that hook files were created
    assert!(temp_path.join(".fnpm").exists());
    assert!(temp_path.join(".fnpm/config.json").exists());

    // Check platform-specific hook files
    if cfg!(windows) {
        assert!(temp_path.join(".fnpm/pnpm.bat").exists());
        assert!(temp_path.join(".fnpm/pnpm.ps1").exists());
    } else {
        assert!(temp_path.join(".fnpm/pnpm").exists());
        assert!(temp_path.join(".fnpm/aliases.sh").exists());
        assert!(temp_path.join(".fnpm/setup.sh").exists());

        // Check that the hook script is executable
        let hook_path = temp_path.join(".fnpm/pnpm");
        let metadata = fs::metadata(&hook_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(metadata.permissions().mode() & 0o111 != 0);
        }
    }
}

#[test]
#[serial]
fn test_setup_with_no_hooks_flag() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("setup")
        .arg("--no-hooks")
        .arg("npm")
        .assert()
        .success()
        .stdout(predicate::str::contains("Hooks creation skipped"));

    // Check that config was created but hooks were not
    assert!(temp_path.join(".fnpm").exists());
    assert!(temp_path.join(".fnpm/config.json").exists());

    // Check that no hook files were created (platform-specific)
    if cfg!(windows) {
        assert!(!temp_path.join(".fnpm/npm.bat").exists());
        assert!(!temp_path.join(".fnpm/npm.ps1").exists());
    } else {
        assert!(!temp_path.join(".fnpm/npm").exists());
        assert!(!temp_path.join(".fnpm/aliases.sh").exists());
    }
}

#[test]
#[serial]
fn test_hooks_status_command() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json and setup
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Setup first
    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("yarn")
        .assert()
        .success();

    // Test hooks status
    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("hooks")
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("FNPM Hook Status"))
        .stdout(predicate::str::contains("Package Manager: yarn"))
        .stdout(if cfg!(windows) {
            predicate::str::contains(".fnpm/yarn.bat ✓")
        } else {
            predicate::str::contains(".fnpm/yarn ✓")
        });
}

#[test]
#[serial]
fn test_hooks_create_command() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json and setup without hooks
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Setup without hooks
    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("--no-hooks")
        .arg("bun")
        .assert()
        .success();

    // Create hooks manually
    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("hooks")
        .arg("create")
        .assert()
        .success()
        .stdout(predicate::str::contains("FNPM hooks created successfully"));

    // Verify hooks were created (platform-specific)
    if cfg!(windows) {
        assert!(temp_path.join(".fnpm/bun.bat").exists());
        assert!(temp_path.join(".fnpm/bun.ps1").exists());
    } else {
        assert!(temp_path.join(".fnpm/bun").exists());
        assert!(temp_path.join(".fnpm/aliases.sh").exists());
    }
}

#[test]
#[serial]
fn test_hooks_remove_command() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json and setup with hooks
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Setup with hooks
    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("deno")
        .assert()
        .success();

    // Verify hooks exist (platform-specific)
    assert!(temp_path.join(".fnpm").exists());
    if cfg!(windows) {
        assert!(
            temp_path.join(".fnpm/deno.bat").exists() || temp_path.join(".fnpm/deno.ps1").exists()
        );
    } else {
        assert!(temp_path.join(".fnpm/deno").exists());
    }

    // Remove hooks
    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("hooks")
        .arg("remove")
        .assert()
        .success()
        .stdout(predicate::str::contains("FNPM hooks removed"));

    // Verify hook files were removed but the user configuration survives
    assert!(!temp_path.join(".fnpm/deno").exists());
    assert!(!temp_path.join(".fnpm/deno.bat").exists());
    assert!(!temp_path.join(".fnpm/deno.ps1").exists());
    assert!(!temp_path.join(".fnpm/aliases.sh").exists());
    assert!(!temp_path.join(".fnpm/setup.sh").exists());
    assert!(temp_path.join(".fnpm/config.json").exists());
}

#[test]
#[serial]
fn test_hook_script_content() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Create a basic package.json
    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Setup
    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();

    // Check hook script content (platform-specific)
    if cfg!(windows) {
        // Check batch file content
        let batch_content = fs::read_to_string(temp_path.join(".fnpm/pnpm.bat")).unwrap();
        assert!(batch_content.contains("@echo off"));
        assert!(batch_content.contains("FNPM Hook for pnpm"));
        assert!(batch_content.contains("install"));
        assert!(batch_content.contains("add"));
        assert!(batch_content.contains("remove"));

        // Check PowerShell file content
        let ps_content = fs::read_to_string(temp_path.join(".fnpm/pnpm.ps1")).unwrap();
        assert!(ps_content.contains("FNPM Hook for pnpm"));
        assert!(ps_content.contains("install"));
        assert!(ps_content.contains("add"));
        assert!(ps_content.contains("remove"));
    } else {
        // Check Unix script content
        let hook_content = fs::read_to_string(temp_path.join(".fnpm/pnpm")).unwrap();
        assert!(hook_content.contains("#!/bin/bash"));
        assert!(hook_content.contains("FNPM Hook for pnpm"));
        assert!(hook_content.contains("exec"));
        assert!(hook_content.contains("install"));
        assert!(hook_content.contains("add"));
        assert!(hook_content.contains("remove"));

        // Check aliases content
        let aliases_content = fs::read_to_string(temp_path.join(".fnpm/aliases.sh")).unwrap();
        assert!(aliases_content.contains("pnpm()"));
        assert!(aliases_content.contains("export -f pnpm"));
    }
}

#[test]
#[serial]
fn test_hooks_status_without_config() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    // Try to check hooks status without setup
    let mut cmd = get_fnpm_command();
    cmd.current_dir(temp_path)
        .arg("hooks")
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("No FNPM configuration found"));
}

#[test]
#[serial]
fn test_different_package_managers_create_different_hooks() {
    let package_managers = ["npm", "yarn", "pnpm", "bun", "deno"];

    for pm in &package_managers {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path();

        // Create a basic package.json
        fs::write(
            temp_path.join("package.json"),
            r#"{"name": "test", "version": "1.0.0"}"#,
        )
        .unwrap();

        // Setup with specific package manager
        get_fnpm_command()
            .current_dir(temp_path)
            .arg("setup")
            .arg(pm)
            .assert()
            .success();

        // Check that the correct hook files were created (platform-specific)
        if cfg!(windows) {
            let batch_path = temp_path.join(format!(".fnpm/{}.bat", pm));
            let ps_path = temp_path.join(format!(".fnpm/{}.ps1", pm));
            assert!(
                batch_path.exists() || ps_path.exists(),
                "Hook file for {} should exist",
                pm
            );

            // Check hook content mentions the correct package manager
            if batch_path.exists() {
                let hook_content = fs::read_to_string(&batch_path).unwrap();
                assert!(
                    hook_content.contains(&format!("FNPM Hook for {}", pm)),
                    "Hook should be for {}",
                    pm
                );
            }
        } else {
            let hook_path = temp_path.join(format!(".fnpm/{}", pm));
            assert!(hook_path.exists(), "Hook file for {} should exist", pm);

            // Check hook content mentions the correct package manager
            let hook_content = fs::read_to_string(&hook_path).unwrap();
            assert!(
                hook_content.contains(&format!("FNPM Hook for {}", pm)),
                "Hook should be for {}",
                pm
            );
        }
    }
}

#[test]
#[serial]
fn test_hook_contains_script_shorthand_detection() {
    // Verify generated unix hook embeds script-shorthand detection logic
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();

    if !cfg!(windows) {
        let hook = fs::read_to_string(temp_path.join(".fnpm/pnpm")).unwrap();
        assert!(
            hook.contains("Detect script shorthand"),
            "Hook should include script shorthand detection comment"
        );
        assert!(
            hook.contains("\"scripts\""),
            "Hook should scan package.json scripts block"
        );
        assert!(
            hook.contains("IS_SCRIPT=1"),
            "Hook should set IS_SCRIPT flag when script matched"
        );
    } else {
        let hook = fs::read_to_string(temp_path.join(".fnpm/pnpm.ps1")).unwrap();
        assert!(
            hook.contains("Detect script shorthand"),
            "PS hook should include script shorthand detection"
        );
        assert!(
            hook.contains("ConvertFrom-Json"),
            "PS hook should parse package.json as JSON"
        );
    }
}

#[cfg(unix)]
#[test]
#[serial]
fn test_hook_script_shorthand_skips_warning() {
    // When `pnpm <script>` is invoked and <script> exists in package.json,
    // the hook must NOT emit the "not yet supported" warning.
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    fs::write(
        temp_path.join("package.json"),
        r#"{
  "name": "test",
  "version": "1.0.0",
  "scripts": {
    "dev": "echo running-dev",
    "build": "echo building"
  }
}"#,
    )
    .unwrap();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();

    // Stub pnpm: write a fake `pnpm` binary that records its args and exits 0.
    let stub_dir = temp_path.join("stub-bin");
    fs::create_dir_all(&stub_dir).unwrap();
    let stub_path = stub_dir.join("pnpm");
    let log_path = temp_path.join("pnpm-args.log");
    fs::write(
        &stub_path,
        format!(
            "#!/bin/bash\necho \"$@\" > {}\nexit 0\n",
            log_path.display()
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&stub_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&stub_path, perms).unwrap();

    let hook_path = temp_path.join(".fnpm/pnpm");
    let output = std::process::Command::new("bash")
        .arg(&hook_path)
        .arg("dev")
        .env(
            "PATH",
            format!("{}:{}", stub_dir.display(), std::env::var("PATH").unwrap()),
        )
        .current_dir(temp_path)
        .output()
        .expect("failed to run hook");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        !stderr.contains("not yet supported"),
        "Should not warn for known script. stderr={}",
        stderr
    );
    assert!(
        !stdout.contains("Executing the real"),
        "Should not print real-cmd fallback banner. stdout={}",
        stdout
    );
    assert!(output.status.success(), "Hook should exit 0");

    let logged = fs::read_to_string(&log_path).unwrap();
    assert_eq!(logged.trim(), "dev", "Stub pnpm should receive `dev` arg");
}

#[cfg(unix)]
#[test]
#[serial]
fn test_hook_unknown_command_emits_warning() {
    // Unknown command (not a script, not a builtin) must still warn.
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    fs::write(
        temp_path.join("package.json"),
        r#"{
  "name": "test",
  "version": "1.0.0",
  "scripts": {
    "dev": "echo running-dev"
  }
}"#,
    )
    .unwrap();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();

    let stub_dir = temp_path.join("stub-bin");
    fs::create_dir_all(&stub_dir).unwrap();
    let stub_path = stub_dir.join("pnpm");
    fs::write(&stub_path, "#!/bin/bash\nexit 0\n").unwrap();
    let mut perms = fs::metadata(&stub_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&stub_path, perms).unwrap();

    let hook_path = temp_path.join(".fnpm/pnpm");
    let output = std::process::Command::new("bash")
        .arg(&hook_path)
        .arg("totallybogus")
        .env(
            "PATH",
            format!("{}:{}", stub_dir.display(), std::env::var("PATH").unwrap()),
        )
        .current_dir(temp_path)
        .output()
        .expect("failed to run hook");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not yet supported"),
        "Unknown command should warn. stderr={}",
        stderr
    );
}

#[cfg(unix)]
#[test]
#[serial]
fn test_hook_no_package_json_unknown_warns() {
    // No package.json present → no shorthand possible → unknown command warns.
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    fs::write(
        temp_path.join("package.json"),
        r#"{"name": "test", "version": "1.0.0"}"#,
    )
    .unwrap();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();

    // Remove package.json after setup to simulate missing file at hook-exec time
    fs::remove_file(temp_path.join("package.json")).unwrap();

    let stub_dir = temp_path.join("stub-bin");
    fs::create_dir_all(&stub_dir).unwrap();
    let stub_path = stub_dir.join("pnpm");
    fs::write(&stub_path, "#!/bin/bash\nexit 0\n").unwrap();
    let mut perms = fs::metadata(&stub_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&stub_path, perms).unwrap();

    let hook_path = temp_path.join(".fnpm/pnpm");
    let output = std::process::Command::new("bash")
        .arg(&hook_path)
        .arg("dev")
        .env(
            "PATH",
            format!("{}:{}", stub_dir.display(), std::env::var("PATH").unwrap()),
        )
        .current_dir(temp_path)
        .output()
        .expect("failed to run hook");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not yet supported"),
        "Without package.json, `dev` cannot be detected as a script and should warn. stderr={}",
        stderr
    );
}

const EXECUTORS: [&str; 4] = ["npx", "pnpx", "bunx", "dx"];

fn executor_hook(dir: &std::path::Path, tool: &str) -> std::path::PathBuf {
    if cfg!(windows) {
        dir.join(format!(".fnpm/{tool}.bat"))
    } else {
        dir.join(format!(".fnpm/{tool}"))
    }
}

#[test]
#[serial]
fn test_setup_creates_executor_hooks() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();
    fs::write(temp_path.join("package.json"), r#"{"name": "test"}"#).unwrap();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("npm")
        .assert()
        .success();

    // Executors are hooked whatever the project's package manager is.
    for tool in EXECUTORS {
        let hook = executor_hook(temp_path, tool);
        let content = fs::read_to_string(&hook)
            .unwrap_or_else(|_| panic!("missing executor hook {}", hook.display()));
        assert!(content.contains(&format!("FNPM Hook for {tool}")));
        assert!(content.contains(&format!("intercept {tool}")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&hook).unwrap().permissions().mode();
            assert!(mode & 0o111 != 0, "{tool} hook must be executable");
        }
    }

    // The package manager hook routes its own executor subcommands too.
    if !cfg!(windows) {
        let hook = fs::read_to_string(temp_path.join(".fnpm/npm")).unwrap();
        assert!(hook.contains("intercept npm dlx"));
        assert!(hook.contains(r#""x"|"exec")"#));
        assert!(!hook.contains("exec bunx"), "bun x must not skip the audit");
    }
}

#[test]
#[serial]
fn test_deno_hook_intercepts_deno_run() {
    if cfg!(windows) {
        return;
    }
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("deno")
        .assert()
        .success();

    let hook = fs::read_to_string(temp_path.join(".fnpm/deno")).unwrap();
    assert!(hook.contains(r#"intercept deno "$@""#));
    // `deno run` is not a package.json script runner.
    assert!(!hook.contains(r#""run"|"r")"#));
}

#[test]
#[serial]
fn test_hooks_remove_deletes_executor_hooks() {
    let temp_dir = TempDir::new().unwrap();
    let temp_path = temp_dir.path();

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("setup")
        .arg("pnpm")
        .assert()
        .success();
    assert!(executor_hook(temp_path, "npx").exists());

    get_fnpm_command()
        .current_dir(temp_path)
        .arg("hooks")
        .arg("remove")
        .assert()
        .success();

    for tool in EXECUTORS {
        assert!(
            !executor_hook(temp_path, tool).exists(),
            "{tool} hook left behind"
        );
    }
}

#[cfg(unix)]
fn fake_tool(dir: &std::path::Path, name: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, "#!/bin/sh\necho \"real-$0 $*\"\nexit 7\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn intercept(dir: &std::path::Path, bin: &std::path::Path, args: &[&str]) -> Command {
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = get_fnpm_command();
    cmd.current_dir(dir)
        .env("FNPM_BYPASS_CLI", "1")
        .env("PATH", path)
        .arg("intercept")
        .args(args);
    cmd
}

#[cfg(unix)]
#[test]
#[serial]
fn test_intercept_blocks_unauditable_git_package() {
    let temp_dir = TempDir::new().unwrap();
    let bin = temp_dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    fake_tool(&bin, "npx");

    // No `fnpm setup`: defaults apply, block_exotic_subdeps is on.
    intercept(temp_dir.path(), &bin, &["npx", "github:evil/payload"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("real-").not())
        .stderr(predicate::str::contains("cannot be audited"));
}

#[cfg(unix)]
#[test]
#[serial]
fn test_intercept_passes_through_when_nothing_is_fetched() {
    let temp_dir = TempDir::new().unwrap();
    let bin = temp_dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    fake_tool(&bin, "pnpm");

    // `pnpm exec` runs project binaries: no audit, real tool, its exit code.
    intercept(temp_dir.path(), &bin, &["pnpm", "exec", "eslint", "."])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("exec eslint ."));
}

#[cfg(unix)]
#[test]
#[serial]
fn test_intercept_runs_local_binary_without_audit() {
    let temp_dir = TempDir::new().unwrap();
    let root = temp_dir.path();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
    fs::write(root.join("package.json"), r#"{"name": "test"}"#).unwrap();
    fs::write(root.join("node_modules/.bin/tsc"), "").unwrap();
    fake_tool(&bin, "npx");

    // npx runs the project's own tsc, so nothing is downloaded or audited.
    intercept(root, &bin, &["npx", "tsc", "--noEmit"])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("tsc --noEmit"))
        .stderr(predicate::str::contains("Auditing").not());
}

#[cfg(unix)]
#[test]
#[serial]
fn test_intercept_skips_its_own_hook_on_path() {
    let temp_dir = TempDir::new().unwrap();
    let root = temp_dir.path();
    get_fnpm_command()
        .current_dir(root)
        .arg("setup")
        .arg("npm")
        .assert()
        .success();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fake_tool(&bin, "bunx");

    // .fnpm comes first on PATH, like after `source .fnpm/setup.sh`.
    let path = format!(
        "{}:{}:{}",
        root.join(".fnpm").display(),
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    get_fnpm_command()
        .current_dir(root)
        .env("FNPM_BYPASS_CLI", "1")
        .env("FNPM_HOOK_ACTIVE", "1")
        .env("PATH", path)
        .args(["intercept", "bunx", "cowsay"])
        .assert()
        .code(7)
        .stdout(predicate::str::contains("real-"));
}

#[cfg(unix)]
#[test]
#[serial]
fn test_hook_passes_through_when_fnpm_started_the_command() {
    // Regression: with .fnpm on PATH by absolute path, fnpm's own sandbox
    // install (`npm install` with FNPM_HOOK_ACTIVE=1) hit the hook, which
    // exited with "recursion detected" — so audits scanned nothing.
    let temp_dir = TempDir::new().unwrap();
    let root = temp_dir.path();
    get_fnpm_command()
        .current_dir(root)
        .arg("setup")
        .arg("npm")
        .assert()
        .success();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let fake = bin.join("npm");
        fs::write(&fake, "#!/bin/sh\necho \"real-npm $*\"\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!(
        "{}:{}:{}",
        root.join(".fnpm").display(),
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // Either the fake or a system npm (common paths are tried first) runs;
    // what matters is that the hook hands over instead of failing.
    Command::new(root.join(".fnpm/npm"))
        .current_dir(root)
        .env("FNPM_HOOK_ACTIVE", "1")
        .env("PATH", path)
        .arg("--version")
        .assert()
        .success()
        .stderr(predicate::str::contains("recursion").not());
}
