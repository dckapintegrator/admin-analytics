# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
import logging

import pytest

from superset.utils.secret_key import (
    assert_secret_key_is_safe,
    MIN_SECRET_KEY_LENGTH,
    PUBLIC_SECRET_KEYS,
    UnsafeSecretKeyError,
)

RANDOM_KEY = "q3V9xYw8Lr2Zp7Tn4Ks6Bm1Hc5Jd0Fg3Ae8Ru2Wi7Oy4"


@pytest.mark.parametrize("key", [None, "", "   ", "\n\t"])
def test_rejects_missing_key(key: str | None) -> None:
    with pytest.raises(UnsafeSecretKeyError, match="not set"):
        assert_secret_key_is_safe(key, is_test_env=False)


@pytest.mark.parametrize("key", sorted(PUBLIC_SECRET_KEYS))
def test_rejects_public_default(key: str) -> None:
    with pytest.raises(UnsafeSecretKeyError, match="publicly known"):
        assert_secret_key_is_safe(key, is_test_env=False)


@pytest.mark.parametrize("key", sorted(PUBLIC_SECRET_KEYS))
def test_rejects_padded_public_default(key: str) -> None:
    with pytest.raises(UnsafeSecretKeyError, match="publicly known"):
        assert_secret_key_is_safe(f"  {key}\n", is_test_env=False)


def test_rejects_short_key() -> None:
    with pytest.raises(UnsafeSecretKeyError, match="shorter than"):
        assert_secret_key_is_safe("a" * (MIN_SECRET_KEY_LENGTH - 1), is_test_env=False)


def test_accepts_random_key() -> None:
    assert_secret_key_is_safe(RANDOM_KEY, is_test_env=False)


def test_accepts_key_of_minimum_length() -> None:
    assert_secret_key_is_safe("a" * MIN_SECRET_KEY_LENGTH, is_test_env=False)


def test_test_env_skips_check_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="superset.utils.secret_key"):
        assert_secret_key_is_safe("TEST_NON_DEV_SECRET", is_test_env=True)
    assert "SECRET_KEY check skipped" in caplog.text
