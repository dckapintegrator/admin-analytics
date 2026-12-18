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
"""
Startup check that rejects a missing, publicly known or weak SECRET_KEY
(CVE-2023-27524).

A public SECRET_KEY lets anyone sign session cookies and CSRF tokens and
decrypt stored database passwords. Superset's built-in check only rejects its
own placeholder key, and only outside debug mode, so deployments call
``assert_secret_key_is_safe`` from their config to enforce a stronger rule.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

MIN_SECRET_KEY_LENGTH = 32

# Keys published in Superset's repository, docs or Helm chart.
PUBLIC_SECRET_KEYS = frozenset(
    {
        "CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET",
        "TEST_NON_DEV_SECRET",
        "thisISaSECRET_1234",
        "YOUR_OWN_RANDOM_GENERATED_SECRET_KEY",
        "\2\1thisismyscretkey\1\2\\e\\y\\y\\h",
    }
)


class UnsafeSecretKeyError(ValueError):
    """Raised when the configured SECRET_KEY is missing, public or too short."""


def assert_secret_key_is_safe(key: str | None, is_test_env: bool) -> None:
    """
    Raise ``UnsafeSecretKeyError`` if ``key`` must not be used.

    A key is rejected when it is empty, matches a publicly known default
    (ignoring surrounding whitespace), or is shorter than
    ``MIN_SECRET_KEY_LENGTH`` characters. The check is skipped, with a
    warning, when ``is_test_env`` is true.

    :param key: the SECRET_KEY value to check
    :param is_test_env: whether Superset runs in its test environment
    :raises UnsafeSecretKeyError: if the key is unsafe and the check applies
    """
    if is_test_env:
        logger.warning("SECRET_KEY check skipped: SUPERSET_TESTENV is set")
        return

    stripped = (key or "").strip()
    if not stripped:
        raise UnsafeSecretKeyError("SUPERSET_SECRET_KEY is not set")
    if stripped in PUBLIC_SECRET_KEYS:
        raise UnsafeSecretKeyError("SUPERSET_SECRET_KEY is a publicly known default")
    if len(stripped) < MIN_SECRET_KEY_LENGTH:
        raise UnsafeSecretKeyError(
            f"SUPERSET_SECRET_KEY is shorter than {MIN_SECRET_KEY_LENGTH} characters"
        )
