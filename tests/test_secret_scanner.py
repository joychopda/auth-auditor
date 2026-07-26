from auditor.core.secret_scanner import scan_text, shannon_entropy


def test_finds_known_shape_anthropic_key():
    text = 'ANTHROPIC_API_KEY = "sk-ant-abcd1234efgh5678ijkl9012mnop3456qrst"\n'
    matches = scan_text(text)
    kinds = {m.kind for m in matches}
    assert "anthropic_api_key" in kinds


def test_masked_never_exposes_full_secret():
    text = 'ANTHROPIC_API_KEY = "sk-ant-abcd1234efgh5678ijkl9012mnop3456qrst"\n'
    match = scan_text(text)[0]
    assert "abcd1234efgh5678ijkl9012mnop3456qrst" not in match.masked


def test_ignores_env_var_reference():
    text = 'API_KEY = os.environ["API_KEY"]\n'
    matches = [m for m in scan_text(text) if m.kind == "high_entropy_literal"]
    assert matches == []


def test_ignores_placeholder_value():
    text = 'API_KEY = "changeme"\n'
    matches = [m for m in scan_text(text) if m.kind == "high_entropy_literal"]
    assert matches == []


def test_ignores_short_low_entropy_values():
    text = 'name = "test_user"\n'
    assert scan_text(text) == []


def test_shannon_entropy_monotonic_with_randomness():
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("aB3xQ9zM")
