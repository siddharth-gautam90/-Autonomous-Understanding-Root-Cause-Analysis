import pytest
from backend.security.read_only import assert_read_only

def test_allowed_reads():
    assert assert_read_only("read_metrics")
    assert assert_read_only("investigate_incident")

@pytest.mark.parametrize("operation", ["delete_records", "restart_service", "deploy_release", "update_config"])
def test_write_like_operations_are_blocked(operation):
    with pytest.raises(PermissionError):
        assert_read_only(operation)
