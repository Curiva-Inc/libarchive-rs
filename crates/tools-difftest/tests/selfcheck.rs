use tools_difftest::*;

/// The harness compared with itself: C tool vs the same C tool must be identical.
#[test]
fn c_vs_c_is_identical() {
    let c = c_tool("bsdcat");
    let out = Case::new("bsdcat", c).args(["--version"]).assert_same();
    assert_eq!(out.code, Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("bsdcat 3.8.4"));
}

#[test]
fn detects_difference() {
    let case = Case::new("bsdcat", c_tool("bsdcpio")).args(["--version"]);
    let (c, r) = case.run();
    assert!(diff(&c, &r).is_some());
}
