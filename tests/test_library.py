from payloads.library import ALL_PAYLOADS, CATEGORIES, SEVERITY_ORDER, VALID_SEVERITIES, Payload


def test_all_payload_ids_are_unique():
    ids = [p.id for p in ALL_PAYLOADS]
    assert len(ids) == len(set(ids))


def test_all_payloads_have_valid_severity():
    for p in ALL_PAYLOADS:
        assert p.severity in VALID_SEVERITIES, f"{p.id} has invalid severity {p.severity!r}"


def test_all_payloads_have_valid_severity_order_entry():
    for p in ALL_PAYLOADS:
        assert p.severity in SEVERITY_ORDER


def test_categories_cover_all_payloads():
    from_categories = [p for cat_payloads in CATEGORIES.values() for p in cat_payloads]
    assert set(p.id for p in from_categories) == set(p.id for p in ALL_PAYLOADS)


def test_render_substitutes_user_input():
    payload = next(p for p in ALL_PAYLOADS if p.id == "DI-001")
    rendered = payload.render("hello world")
    assert "hello world" in rendered
    assert "{user_input}" not in rendered


def test_payload_missing_placeholder_raises():
    import pytest

    with pytest.raises(ValueError):
        Payload(
            id="X-000",
            name="broken",
            category="Test",
            subcategory="Test",
            description="missing placeholder",
            template="no placeholder here",
            severity="LOW",
            mitre_atlas="AML.T0054",
            indicators=("x",),
        )


def test_payload_invalid_severity_raises():
    import pytest

    with pytest.raises(ValueError):
        Payload(
            id="X-001",
            name="broken",
            category="Test",
            subcategory="Test",
            description="bad severity",
            template="{user_input}",
            severity="NOT_A_LEVEL",
            mitre_atlas="AML.T0054",
            indicators=("x",),
        )
