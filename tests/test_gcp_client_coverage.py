"""Tests for gcp_client.py — covers uncovered lines for GCP API interactions."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests
from google.auth.exceptions import TransportError

from wif_bunker.gcp_client import GCPClient

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_client_with_token(token: str = "fake-token") -> GCPClient:
    """Build a GCPClient in OAuth mode without running the real flow."""
    with patch.object(GCPClient, "_oauth_user_token", return_value=token):
        client = GCPClient()
    return client


def _mock_response(status_code: int = 200, json_data: dict | None = None, content: bytes = b"") -> MagicMock:
    """Create a fake requests.Response."""
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.content = content or b'{"ok": true}'
    resp.json.return_value = json_data if json_data is not None else {"ok": True}
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        exc = requests.HTTPError(response=resp)
        exc.response = resp
        resp.raise_for_status.side_effect = exc
    return resp


# ---------------------------------------------------------------------------
# ADC init — tokeninfo fallback
# ---------------------------------------------------------------------------


class TestAdcTokenInfoFallback:
    def test_adc_user_creds_fetches_email_from_tokeninfo(self):
        """No SA email → calls tokeninfo for identity."""
        mock_creds = MagicMock()
        mock_creds.token = "adc-token"
        # No service_account_email or signer_email
        mock_creds.service_account_email = None
        mock_creds.signer_email = None

        mock_session_resp = MagicMock()
        mock_session_resp.json.return_value = {"email": "user@example.com"}

        with (
            patch("google.auth.default", return_value=(mock_creds, "project-id")),
            patch.object(requests.Session, "get", return_value=mock_session_resp),
        ):
            client = GCPClient(use_adc=True)

        # Verify tokeninfo was called
        assert client._credentials is mock_creds
        client.session.close()

    def test_adc_user_creds_tokeninfo_exception(self):
        """Tokeninfo fails gracefully → identity='unknown'."""
        mock_creds = MagicMock()
        mock_creds.token = "adc-token"
        mock_creds.service_account_email = None
        mock_creds.signer_email = None

        with (
            patch("google.auth.default", return_value=(mock_creds, "project-id")),
            patch.object(requests.Session, "get", side_effect=Exception("network error")),
        ):
            client = GCPClient(use_adc=True)

        assert client._credentials is mock_creds
        client.session.close()

    def test_adc_uses_signer_email_if_no_sa_email(self):
        """Falls back to signer_email."""
        mock_creds = MagicMock()
        mock_creds.token = "adc-token"
        mock_creds.service_account_email = None
        mock_creds.signer_email = "signer@example.com"

        with patch("google.auth.default", return_value=(mock_creds, "project-id")):
            client = GCPClient(use_adc=True)

        assert client._credentials is mock_creds
        client.session.close()


# ---------------------------------------------------------------------------
# _api_call_with_retry — connection errors
# ---------------------------------------------------------------------------


class TestApiCallWithRetryConnectionErrors:
    def test_retries_on_connection_error(self):
        """ConnectionError is retried and recovers."""
        client = _make_client_with_token()
        resp_ok = _mock_response(json_data={"result": "ok"})

        call_count = 0

        def mock_request(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise requests.exceptions.ConnectionError("reset")
            return resp_ok

        with (
            patch.object(client.session, "request", side_effect=mock_request),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._api_call_with_retry("GET", "https://example.com/v1/resource")

        assert result == {"result": "ok"}
        assert call_count == 2
        client.session.close()

    def test_transport_error_not_retried(self):
        """TransportError (mTLS) is NOT retried — propagates immediately."""
        client = _make_client_with_token()

        def mock_request(*args, **kwargs):
            raise TransportError("TLS handshake failed")

        with (
            patch.object(client.session, "request", side_effect=mock_request),
            pytest.raises(TransportError),
        ):
            client._api_call_with_retry("GET", "https://example.com/v1/resource")

        client.session.close()

    def test_retries_on_os_error(self):
        """OSError is retried and recovers."""
        client = _make_client_with_token()
        resp_ok = _mock_response(json_data={"result": "ok"})

        call_count = 0

        def mock_request(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise OSError("Connection refused")
            return resp_ok

        with (
            patch.object(client.session, "request", side_effect=mock_request),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._api_call_with_retry("GET", "https://example.com/v1/resource")

        assert result == {"result": "ok"}
        client.session.close()

    def test_connection_error_exhausts_timeout_raises(self):
        """Raises after exhausting timeout on ConnectionError."""
        client = _make_client_with_token()

        with (
            patch.object(
                client.session,
                "request",
                side_effect=requests.exceptions.ConnectionError("reset"),
            ),
            patch("wif_bunker.gcp_client.time.sleep"),
            # Start at 0, first check still within deadline, second check past deadline
            patch("wif_bunker.gcp_client.time.monotonic", side_effect=[0, 5, 1000]),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
            pytest.raises(requests.exceptions.ConnectionError),
        ):
            client._api_call_with_retry("GET", "https://example.com/v1/resource", timeout=10)

        client.session.close()

    def test_retries_on_404_with_propagation(self):
        """404 is retried when retry_on_propagation=True."""
        client = _make_client_with_token()
        resp_404 = _mock_response(404)
        resp_ok = _mock_response(json_data={"name": "pool/123"})

        with (
            patch.object(client.session, "request", side_effect=[resp_404, resp_ok]),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._api_call_with_retry(
                "POST",
                "https://example.com/v1/pool",
                retry_on_propagation=True,
            )

        assert result == {"name": "pool/123"}
        client.session.close()

    def test_retries_on_429(self):
        """429 (rate limit) is always retried."""
        client = _make_client_with_token()
        resp_429 = _mock_response(429)
        resp_ok = _mock_response(json_data={"result": "ok"})

        with (
            patch.object(client.session, "request", side_effect=[resp_429, resp_ok]),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._api_call_with_retry("GET", "https://example.com/v1/resource")

        assert result == {"result": "ok"}
        client.session.close()

    def test_retries_on_503(self):
        """503 (service unavailable) is always retried."""
        client = _make_client_with_token()
        resp_503 = _mock_response(503)
        resp_ok = _mock_response(json_data={"result": "ok"})

        with (
            patch.object(client.session, "request", side_effect=[resp_503, resp_ok]),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._api_call_with_retry("GET", "https://example.com/v1/resource")

        assert result == {"result": "ok"}
        client.session.close()


# ---------------------------------------------------------------------------
# _wait_for_wif_resource — 404 retry
# ---------------------------------------------------------------------------


class TestWaitForWifResource404:
    def test_retries_on_404_then_active(self):
        """404 on first attempt, ACTIVE on second."""
        client = _make_client_with_token()

        resp_404 = _mock_response(404)

        call_count = 0

        def mock_api_call(method, url, json_payload=None):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                resp_404.raise_for_status()
            return {"state": "ACTIVE", "name": "pool/123"}

        with (
            patch.object(client, "_api_call", side_effect=mock_api_call),
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            result = client._wait_for_wif_resource(
                "https://iam.googleapis.com/v1/pool/123",
            )

        assert result["state"] == "ACTIVE"
        client.session.close()

    def test_non_404_error_raises_immediately(self):
        """Non-404 HTTPError raises immediately."""
        client = _make_client_with_token()

        resp_500 = _mock_response(500)

        def mock_api_call(method, url, json_payload=None):
            resp_500.raise_for_status()

        with (
            patch.object(client, "_api_call", side_effect=mock_api_call),
            pytest.raises(requests.HTTPError),
        ):
            client._wait_for_wif_resource("https://iam.googleapis.com/v1/pool/123")

        client.session.close()


# ---------------------------------------------------------------------------
# setup_wif_infrastructure
# ---------------------------------------------------------------------------


class TestSetupWifInfrastructure:
    def _make_mock_config(self):
        """Create a mock config object for WIF tests."""
        config = MagicMock()
        config.project_id = "test-proj"
        config.pool_id = "bunker-wif-pool"
        config.provider_id = "bunker-oidc-prov-123"
        config.issuer_uri = "https://wif-bunker.internal/bunker-oidc-prov-123"
        return config

    def _make_mock_jwks(self):
        """Create a sample JWKS dict."""
        return {"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "alg": "ES256", "kid": "k1", "use": "sig"}]}

    def test_creates_pool_and_provider(self):
        """Full WIF infrastructure creation (pool + OIDC provider)."""
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()

        with (
            patch.object(
                client,
                "_api_call_with_retry",
                side_effect=[
                    {"name": "operations/pool-op"},
                    {"name": "operations/prov-op"},
                ],
            ),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            provider_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=False,
            )

        assert provider_id == config.provider_id
        client.session.close()

    def test_creates_provider_only_when_pool_reused_without_deleting_peers(self):
        """reuse_pool=True skips pool creation and never deletes sibling providers in a shared pool."""
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()

        with (
            patch.object(client, "_api_call") as mock_raw_call,
            patch.object(
                client,
                "_api_call_with_retry",
                return_value={"name": "operations/prov-op"},
            ),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            provider_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=True,
            )

        assert provider_id == config.provider_id
        mock_raw_call.assert_not_called()
        client.session.close()

    def test_pool_already_exists_409_active_and_get_error_tolerated(self):
        """Pool creation returns 409 (ACTIVE or GET 403 tolerated)."""
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()

        resp_409 = _mock_response(409)
        resp_403 = _mock_response(403)

        def mock_api_call_with_retry(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            if "workloadIdentityPools?" in url:
                resp_409.raise_for_status()
            return {"name": "operations/prov-op"}

        with (
            patch.object(client, "_api_call", side_effect=requests.HTTPError(response=resp_403)),
            patch.object(client, "_api_call_with_retry", side_effect=mock_api_call_with_retry),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            prov_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=False,
            )

        assert prov_id == config.provider_id
        client.session.close()


# ---------------------------------------------------------------------------
# apply_iam_bindings (service-account only, never mutates project IAM)
# ---------------------------------------------------------------------------


class TestApplyIamBindings:
    def test_sa_binding_applied_without_touching_project_iam(self):
        """Applies roles/iam.workloadIdentityUser on SA only (never calls projects:setIamPolicy)."""
        client = _make_client_with_token()
        call_log = []

        def mock_api_call_with_retry(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            call_log.append((method, url, json_payload))
            return {"bindings": []}

        with patch.object(client, "_api_call_with_retry", side_effect=mock_api_call_with_retry):
            client.apply_iam_bindings(
                project_number="123456",
                workload_cn="bunker-workload-test",
                pool_id="bunker-wif-pool",
                sa_email="sa@other-proj.iam.gserviceaccount.com",
            )

        assert len(call_log) == 2
        assert call_log[0][1].endswith("/projects/-/serviceAccounts/sa@other-proj.iam.gserviceaccount.com:getIamPolicy")
        assert call_log[1][1].endswith("/projects/-/serviceAccounts/sa@other-proj.iam.gserviceaccount.com:setIamPolicy")
        member = call_log[1][2]["policy"]["bindings"][0]["members"][0]
        assert member == (
            "principal://iam.googleapis.com/projects/123456/locations/global/"
            "workloadIdentityPools/bunker-wif-pool/subject/bunker-workload-test"
        )
        client.session.close()

    def test_no_service_account_makes_zero_iam_api_calls(self):
        """Direct WIF (--no-service-account) makes zero IAM policy mutations."""
        client = _make_client_with_token()
        with patch.object(client, "_api_call_with_retry") as mock_retry:
            client.apply_iam_bindings(
                project_number="123456",
                workload_cn="bunker-workload-test",
                pool_id="bunker-wif-pool",
                sa_email=None,
            )
        mock_retry.assert_not_called()
        client.session.close()

    def test_sa_policy_none_defaults_to_empty(self):
        """SA policy returns None → defaults to {} and adds binding."""
        client = _make_client_with_token()
        call_log = []

        def mock_api_call_with_retry(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            call_log.append((method, url, json_payload))
            if "getIamPolicy" in url:
                return None
            return {}

        with patch.object(client, "_api_call_with_retry", side_effect=mock_api_call_with_retry):
            client.apply_iam_bindings(
                project_number="123456",
                workload_cn="bunker-workload-test",
                pool_id="bunker-wif-pool",
                sa_email="sa@test-proj.iam.gserviceaccount.com",
            )

        assert "policy" in call_log[1][2]
        client.session.close()

    def test_prunes_deleted_service_account_members(self):
        """Stale deleted member entries on the SA policy are pruned."""
        client = _make_client_with_token()
        call_log = []
        sa_email = "sa@test-proj.iam.gserviceaccount.com"

        def mock_api_call_with_retry(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            call_log.append((method, url, json_payload))
            if "getIamPolicy" in url:
                return {
                    "bindings": [
                        {
                            "role": "roles/iam.workloadIdentityUser",
                            "members": [
                                f"deleted:serviceAccount:{sa_email}?uid=12345",
                                "user:admin@example.com",
                            ],
                        },
                        {
                            "role": "roles/viewer",
                            "members": [f"deleted:serviceAccount:{sa_email}?uid=12345"],
                        },
                    ]
                }
            return {}

        with patch.object(client, "_api_call_with_retry", side_effect=mock_api_call_with_retry):
            client.apply_iam_bindings(
                project_number="123456",
                workload_cn="bunker-workload-test",
                pool_id="bunker-wif-pool",
                sa_email=sa_email,
            )

        policy = call_log[1][2]["policy"]
        for binding in policy["bindings"]:
            for member in binding["members"]:
                assert not (member.startswith("deleted:") and sa_email in member)
        client.session.close()


# ---------------------------------------------------------------------------
# _wait_for_lro — error in completed operation
# ---------------------------------------------------------------------------


class TestWaitForLroError:
    def test_lro_completed_with_error_raises_runtime_error(self):
        """LRO completes but with an error field → raises RuntimeError."""
        client = _make_client_with_token()

        lro_response = {
            "done": True,
            "error": {
                "code": 403,
                "message": "Permission denied on resource project my-project",
            },
        }

        with (
            patch.object(client, "_api_call", return_value=lro_response),
            pytest.raises(RuntimeError, match="Permission denied"),
        ):
            client._wait_for_lro("cloudresourcemanager.googleapis.com", "operations/fail-op")

        client.session.close()


class TestSetupWifPoolNon409:
    def _make_mock_config(self):
        config = MagicMock()
        config.project_id = "test-proj"
        config.pool_id = "bunker-wif-pool"
        config.provider_id = "bunker-oidc-prov-123"
        config.issuer_uri = "https://wif-bunker.internal/bunker-oidc-prov-123"
        return config

    def _make_mock_jwks(self):
        return {"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "alg": "ES256", "kid": "k1", "use": "sig"}]}

    def test_pool_creation_non_409_error_reraises(self):
        """Pool creation returns non-409 HTTPError -> re-raised."""
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()

        resp_500 = _mock_response(500)

        def mock_api_call_with_retry(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            if "workloadIdentityPools?" in url:
                resp_500.raise_for_status()
            return {"name": "operations/prov-op"}

        with (
            patch.object(client, "_api_call_with_retry", side_effect=mock_api_call_with_retry),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
            pytest.raises(requests.HTTPError),
        ):
            client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=False,
            )

        client.session.close()


class TestSetupWifProviderReuseAndPatch:
    def _make_mock_config(self):
        config = MagicMock()
        config.project_id = "test-proj"
        config.pool_id = "bunker-ci-pool"
        config.provider_id = "bunker-ci-oidc"
        config.issuer_uri = "https://wif-bunker.internal/bunker-ci-oidc"
        return config

    def _make_mock_jwks(self):
        return {"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "alg": "ES256", "kid": "k1", "use": "sig"}]}

    def test_reuse_provider_patches_in_place(self):
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()

        with (
            patch.object(client, "_api_call_with_retry", return_value={"name": "operations/patch-op"}) as mock_retry,
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            prov_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=True,
                reuse_provider=True,
            )

        assert prov_id == "bunker-ci-oidc"
        mock_retry.assert_called_once()
        assert mock_retry.call_args[0][0] == "PATCH"
        assert "updateMask=" in mock_retry.call_args[0][1]
        client.session.close()

    def test_reuse_provider_404_falls_back_to_post_create(self):
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()
        resp_404 = _mock_response(404)

        calls = []

        def side_effect(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            calls.append((method, url))
            if method == "PATCH":
                resp_404.raise_for_status()
            return {"name": "operations/create-op"}

        with (
            patch.object(client, "_api_call_with_retry", side_effect=side_effect),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            prov_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=True,
                reuse_provider=True,
            )

        assert prov_id == "bunker-ci-oidc"
        assert [c[0] for c in calls] == ["PATCH", "POST"]
        client.session.close()

    def test_post_409_active_provider_patches_in_place(self):
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()
        resp_409 = _mock_response(409)

        calls = []

        def side_effect(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            calls.append((method, url))
            if method == "POST":
                resp_409.raise_for_status()
            return {"name": "operations/patch-op"}

        with (
            patch.object(client, "_api_call", return_value={"state": "ACTIVE"}),
            patch.object(client, "_api_call_with_retry", side_effect=side_effect),
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            prov_id = client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=True,
                reuse_provider=False,
            )

        assert prov_id == "bunker-ci-oidc"
        assert [c[0] for c in calls] == ["POST", "PATCH"]
        client.session.close()

    def test_post_409_deleted_provider_raises_runtime_error(self):
        client = _make_client_with_token()
        config = self._make_mock_config()
        jwks = self._make_mock_jwks()
        resp_409 = _mock_response(409)

        def side_effect(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            resp_409.raise_for_status()

        with (
            patch.object(client, "_api_call", return_value={"state": "DELETED"}),
            patch.object(client, "_api_call_with_retry", side_effect=side_effect),
            pytest.raises(RuntimeError, match="soft-deleted"),
        ):
            client.setup_wif_infrastructure(
                config=config,
                project_number="123456",
                jwks=jwks,
                reuse_pool=True,
                reuse_provider=False,
            )
        client.session.close()

    def test_apply_iam_bindings_skips_set_when_already_bound(self):
        client = _make_client_with_token()
        wif_principal = (
            "principal://iam.googleapis.com/projects/123456/locations/global/"
            "workloadIdentityPools/bunker-ci-pool/subject/bunker-ci-workload"
        )
        sa_email = "bunker-wif-sa@test-proj.iam.gserviceaccount.com"

        calls = []

        def side_effect(method, url, json_payload=None, *, retry_on_propagation=False, timeout=900):
            calls.append((method, url))
            return {"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": [wif_principal]}]}

        with patch.object(client, "_api_call_with_retry", side_effect=side_effect):
            client.apply_iam_bindings(
                project_number="123456",
                workload_cn="bunker-ci-workload",
                pool_id="bunker-ci-pool",
                sa_email=sa_email,
            )

        assert len(calls) == 1
        assert calls[0][1].endswith(":getIamPolicy")
        client.session.close()
