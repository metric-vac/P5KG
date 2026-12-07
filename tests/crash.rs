//! A panic in a job leaves a crash report and fails the job with a message pointing at it.

#[test]
fn panic_writes_a_report() {
    let dir = std::env::temp_dir().join(format!("p5kg-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // SAFETY: the only test in this binary, set before any thread starts.
    unsafe { std::env::set_var("P5KG_CRASH_DIR", &dir) };
    ps5pkgtool::crash::install_hook("crash-test");

    let err = ps5pkgtool::crash::catch(|| -> anyhow::Result<()> { panic!("test panic {}", 42) }).unwrap_err().to_string();
    let report = ps5pkgtool::crash::last_report().expect("a report was written");
    assert!(report.starts_with(&dir), "{}", report.display());
    assert!(err.contains("internal error (test panic 42)") && err.contains(&report.display().to_string()), "{err}");

    let text = std::fs::read_to_string(&report).unwrap();
    for want in ["P5KG crash report", "app:       crash-test", "message:   test panic 42", "tests/crash.rs", "backtrace:"] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
