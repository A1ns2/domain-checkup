from app.models import Finding, Status
from app.report import build_report


def finding(key, status, points, max_points):
    return Finding(key, "Area", key, status, "detail", "fix", points, max_points)


def test_score_leaves_out_what_could_not_be_checked():
    report = build_report("example.com", [
        finding("a", Status.PASS, 30, 30), finding("b", Status.FAIL, 0, 20), finding("c", Status.UNKNOWN, 0, 50),
    ])
    assert (report.score, report.points_checked) == (60, 50)


def test_no_score_when_too_little_was_checked():
    assert build_report("example.com", [finding("a", Status.PASS, 20, 20)]).score is None
    # E-mail alone is 45 points
    assert build_report("example.com", [finding("mail", Status.FAIL, 0, 45), finding("site", Status.UNKNOWN, 0, 55)]).score is None


def test_most_important_fix_comes_first():
    report = build_report("example.com", [
        finding("small", Status.WARN, 0, 2), finding("ok", Status.PASS, 25, 25),
        finding("big", Status.FAIL, 0, 25), finding("half", Status.WARN, 10, 20),
    ])
    assert [f.key for f in report.fixes] == ["big", "half", "small"]


def test_areas_keep_their_order():
    findings = [Finding(k, a, k, Status.PASS, "") for k, a in (("1", "Z"), ("2", "A"), ("3", "Z"))]
    areas = build_report("example.com", findings).areas
    assert [(name, [f.key for f in items]) for name, items in areas.items()] == [("Z", ["1", "3"]), ("A", ["2"])]
