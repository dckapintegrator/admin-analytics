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
from superset.utils.encrypt import SecretsMigrator


def test_discover_encrypted_fields_finds_model_tables() -> None:
    """
    `superset re-encrypt-secrets` must find the encrypted columns of models
    built on Flask-AppBuilder's declarative base, whose MetaData is distinct
    from `db.metadata`. If it finds none, re-encryption silently does nothing.
    """
    from superset.databases.ssh_tunnel.models import SSHTunnel  # noqa: F401
    from superset.models.core import Database  # noqa: F401

    encrypted_fields = SecretsMigrator("").discover_encrypted_fields()

    assert {"password", "encrypted_extra", "server_cert"} <= set(
        encrypted_fields["dbs"]
    )
    assert {"username", "password", "private_key", "private_key_password"} <= set(
        encrypted_fields["ssh_tunnels"]
    )
    assert {"access_token", "refresh_token"} <= set(
        encrypted_fields["database_user_oauth2_tokens"]
    )
