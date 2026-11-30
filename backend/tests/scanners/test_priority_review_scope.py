"""A priority config may name a review scope, by a known name, for Python or JavaScript."""

import json
from pathlib import Path
from typing import Any

import pytest

from app.scanners.profile import REVIEW_SCOPES, ProfileError, load_profile
from tests.scanners.test_profile import _sha, _write_profile


def _write(root: Path, **extra: Any) -> None:
    """The minimal profile of test_profile, its one language config carrying `extra`."""
    manifest = _write_profile(root)
    config = {**json.loads((root / "js.json").read_text(encoding="utf-8")), **extra}
    data = json.dumps(config).encode()
    (root / "js.json").write_bytes(data)
    manifest["files"]["js.json"] = _sha(data)
    (root / "profile.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_a_python_config_may_name_a_known_scope(tmp_path):
    (scope,) = REVIEW_SCOPES
    _write(tmp_path, language="python", review_scope=scope)
    profile = load_profile(tmp_path, "profile.json")
    assert profile.configs["javascript"]["review_scope"] == scope


def test_an_unknown_scope_is_refused(tmp_path):
    _write(tmp_path, language="python", review_scope="review-scope-v9")
    with pytest.raises(ProfileError, match="Unknown review scope: 'review-scope-v9'"):
        load_profile(tmp_path, "profile.json")


def test_a_javascript_config_may_name_a_known_scope(tmp_path):
    # command-injection-v0.11: the folder part of the scope's pattern applies to any language.
    (scope,) = REVIEW_SCOPES
    _write(tmp_path, language="javascript", review_scope=scope)
    profile = load_profile(tmp_path, "profile.json")
    assert profile.configs["javascript"]["review_scope"] == scope


def test_a_scope_on_another_language_is_refused(tmp_path):
    (scope,) = REVIEW_SCOPES
    _write(tmp_path, language="go", review_scope=scope)
    with pytest.raises(ProfileError, match="defined for Python and JavaScript configs only"):
        load_profile(tmp_path, "profile.json")
