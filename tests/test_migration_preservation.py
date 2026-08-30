from pathlib import Path


def test_v19_migration_is_additive():
    text = Path("migrations/versions/20260830_02_v19_platform.py").read_text()
    assert 'down_revision = "20260830_01"' in text
    assert "drop_table(" not in text
    assert "drop_column(" not in text
    assert "DELETE FROM tenants" not in text
    assert "DELETE FROM scans" not in text
    assert "DELETE FROM findings" not in text
    assert "DELETE FROM changes" not in text
