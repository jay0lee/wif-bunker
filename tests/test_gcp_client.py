"""Tests for wif_bunker.gcp_client (ADC & OAuth auth, retry/LRO helpers, WIF provisioning, SA IAM)."""

from __future__ import annotations

import json
import urllib.parse
from unittest.mock import MagicMock, patch

import google.auth.exceptions
import pytest
import requests

from wif_bunker.config import WorkloadConfig
from wif_bunker.gcp_client import GCPClient


def _make_client_with_token(token: str = "fake-token") -> GCPClient:
    """Build a GCPClient in OAuth mode without running the browser flow."""
    with patch.object(GCPClient, "_oauth_user_token", return_value=token):
        return GCPClient()


def _mock_response(status_code: int = 200, json_data: dict | None = None, content: bytes = b"") -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.content = content if json_data is None else b'{"ok": true}'
    resp.text = ""
    resp.json.return_value = json_data if json_data is not None else {}
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.HTTPError(response=resp)
    return resp


class TestGCPClientInitAndOAuth:
    def test_init_adc_mode_with_sa_and_user_tokeninfo(self):
        mock_creds = MagicMock(token="adc-token", service_account_email="sa@test.iam.gserviceaccount.com")
        with patch("google.auth.default", return_value=(mock_creds, "proj")):
            with GCPClient(use_adc=True) as client:
                assert client._credentials is mock_creds
                assert client._token is None
        mock_creds.refresh.assert_called_once()

        # User ADC fallback to tokeninfo (and graceful fallback on failure)
        user_creds = MagicMock(token="user-tok", service_account_email=None, signer_email=None)
        with (
            patch("google.auth.default", return_value=(user_creds, "proj")),
            patch("requests.Session.get", return_value=_mock_response(json_data={"email": "me@example.com"})),
        ):
            with GCPClient(use_adc=True) as client2:
                assert client2._credentials is user_creds

        with (
            patch("google.auth.default", return_value=(user_creds, "proj")),
            patch("requests.Session.get", side_effect=RuntimeError("offline")),
        ):
            with GCPClient(use_adc=True) as client3:
                assert client3._credentials is user_creds

    @pytest.mark.parametrize(
        ("exc", "match"),
        [
            (google.auth.exceptions.DefaultCredentialsError("missing"), "No Google credentials found"),
            (google.auth.exceptions.OAuthError("bad pool"), "WIF token exchange failed"),
            (google.auth.exceptions.RefreshError("revoked"), "Failed to refresh Google credentials"),
            (google.auth.exceptions.TransportError("offline"), "Network error during authentication"),
        ],
    )
    def test_use_adc_auth_errors_wrapped_as_runtime_error(self, exc, match):
        if isinstance(exc, google.auth.exceptions.DefaultCredentialsError):
            with (
                patch("wif_bunker.gcp_client.google.auth.default", side_effect=exc),
                pytest.raises(RuntimeError, match=match),
            ):
                GCPClient(use_adc=True)
        else:
            mock_creds = MagicMock()
            mock_creds.refresh.side_effect = exc
            with (
                patch("wif_bunker.gcp_client.google.auth.default", return_value=(mock_creds, None)),
                pytest.raises(RuntimeError, match=match),
            ):
                GCPClient(use_adc=True)

    def test_oauth_user_token_loopback_redirect_and_client_secrets(self, tmp_path):
        secrets_file = tmp_path / "client_secrets.json"
        secrets_file.write_text(
            json.dumps({"installed": {"client_id": "custom-id", "client_secret": "custom-sec"}}),
            encoding="utf-8",
        )

        def simulate_browser_redirect(auth_url: str) -> bool:
            import threading

            parsed = urllib.parse.urlparse(auth_url)
            qs = urllib.parse.parse_qs(parsed.query)
            redirect_uri = qs["redirect_uri"][0]
            state = qs["state"][0]
            assert qs["client_id"][0] == "custom-id"

            def _send_callbacks() -> None:
                requests.get(f"{redirect_uri}?state=wrong&code=bad", timeout=5)
                requests.get(f"{redirect_uri}?state={state}&code=loopback-code-123", timeout=5)

            threading.Thread(target=_send_callbacks, daemon=True).start()
            return True

        inputs = iter(["", EOFError()])

        def fake_input(_prompt: str = "") -> str:
            val = next(inputs)
            if isinstance(val, BaseException):
                raise val
            return val

        with (
            patch("builtins.input", side_effect=fake_input),
            patch("webbrowser.open", side_effect=simulate_browser_redirect),
            patch(
                "wif_bunker.gcp_client.requests.post",
                return_value=_mock_response(json_data={"access_token": "ya29.loopback", "expires_in": 3600}),
            ) as mock_post,
        ):
            with GCPClient(use_adc=False, client_secrets_file=str(secrets_file)) as client:
                assert client._token == "ya29.loopback"
        assert mock_post.call_args.kwargs["data"]["code"] == "loopback-code-123"

    def test_oauth_user_token_pasted_url_and_raw_code(self):
        # 1) Pasted redirect URL when webbrowser.open fails
        pasted_inputs = iter(["", "http://localhost:9999/?code=pasted-url-code&state=xyz"])
        with (
            patch("builtins.input", side_effect=lambda _p="": next(pasted_inputs)),
            patch("webbrowser.open", side_effect=OSError("headless")),
            patch(
                "wif_bunker.gcp_client.requests.post",
                return_value=_mock_response(json_data={"access_token": "ya29.pasted", "expires_in": 3600}),
            ),
        ):
            with GCPClient(use_adc=False) as client:
                assert client._token == "ya29.pasted"

        # 2) Raw '4/...' auth code
        raw_inputs = iter(["", "4/raw-google-code"])
        with (
            patch("builtins.input", side_effect=lambda _p="": next(raw_inputs)),
            patch("webbrowser.open", return_value=True),
            patch(
                "wif_bunker.gcp_client.requests.post",
                return_value=_mock_response(json_data={"access_token": "ya29.raw", "expires_in": 3600}),
            ),
        ):
            with GCPClient(use_adc=False) as client2:
                assert client2._token == "ya29.raw"


class TestApiCallsRetriesAndPolling:
    def test_api_call_oauth_adc_and_empty_body(self):
        with _make_client_with_token("tok-123") as client:
            with patch.object(
                client.session, "request", return_value=_mock_response(json_data={"name": "projects/123"})
            ) as mock_req:
                assert client._api_call("POST", "https://example.com/v1/x", json_payload={"a": 1}) == {
                    "name": "projects/123"
                }
            assert mock_req.call_args.kwargs["headers"]["Authorization"] == "Bearer tok-123"
            assert mock_req.call_args.kwargs["json"] == {"a": 1}

            empty_resp = _mock_response(json_data=None, content=b"")
            with patch.object(client.session, "request", return_value=empty_resp):
                assert client._api_call("DELETE", "https://example.com/v1/x") is None

        mock_creds = MagicMock(token="adc-tok", service_account_email="sa@test.iam.gserviceaccount.com")
        with patch("google.auth.default", return_value=(mock_creds, "proj")), GCPClient(use_adc=True) as adc_client:
            with patch.object(adc_client.session, "request", return_value=_mock_response(json_data={"ok": True})):
                assert adc_client._api_call("GET", "https://example.com/v1/x") == {"ok": True}
            mock_creds.apply.assert_called_once()

    def test_api_call_with_retry_branches(self):
        with (
            _make_client_with_token() as client,
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            # Transient 429/500/503 always retried
            for status in (429, 500, 503):
                with patch.object(
                    client.session, "request", side_effect=[_mock_response(status), _mock_response(json_data={"ok": 1})]
                ):
                    assert client._api_call_with_retry("GET", "https://example.com/v1/r") == {"ok": 1}

            # 403/404 and 400 'does not exist' retried ONLY when retry_on_propagation=True
            with (
                patch.object(client.session, "request", return_value=_mock_response(403)),
                pytest.raises(requests.HTTPError),
            ):
                client._api_call_with_retry("POST", "https://example.com/v1/r")

            for prop_resp in (_mock_response(403), _mock_response(404)):
                with patch.object(
                    client.session, "request", side_effect=[prop_resp, _mock_response(json_data={"ok": 2})]
                ):
                    assert client._api_call_with_retry(
                        "POST", "https://example.com/v1/r", retry_on_propagation=True
                    ) == {"ok": 2}

            sa_400 = _mock_response(400)
            sa_400.text = "Service account sa@p.iam.gserviceaccount.com does not exist."
            with patch.object(client.session, "request", side_effect=[sa_400, _mock_response(json_data={"ok": 3})]):
                assert client._api_call_with_retry("POST", "https://example.com/v1/r", retry_on_propagation=True) == {
                    "ok": 3
                }

            # ConnectionError / OSError retried until deadline
            for net_err in (requests.exceptions.ConnectionError("reset"), OSError("refused")):
                with patch.object(
                    client.session, "request", side_effect=[net_err, _mock_response(json_data={"ok": 4})]
                ):
                    assert client._api_call_with_retry("GET", "https://example.com/v1/r") == {"ok": 4}

            # Timeout exhaustion on HTTP 403 and ConnectionError
            with (
                patch.object(client.session, "request", return_value=_mock_response(403)),
                patch("wif_bunker.gcp_client.time.monotonic", side_effect=[0, 5, 1000]),
                pytest.raises(requests.HTTPError),
            ):
                client._api_call_with_retry("POST", "https://example.com/v1/r", retry_on_propagation=True, timeout=10)

            with (
                patch.object(client.session, "request", side_effect=requests.exceptions.ConnectionError("down")),
                patch("wif_bunker.gcp_client.time.monotonic", side_effect=[0, 5, 1000]),
                pytest.raises(requests.exceptions.ConnectionError),
            ):
                client._api_call_with_retry("GET", "https://example.com/v1/r", timeout=10)

    def test_wait_for_lro_and_wif_resource(self):
        with (
            _make_client_with_token() as client,
            patch("wif_bunker.gcp_client.time.sleep"),
            patch("wif_bunker.gcp_client.random.uniform", return_value=0.1),
        ):
            with patch.object(client, "_api_call", side_effect=[{"done": False}, {"done": True, "response": {}}]):
                assert client._wait_for_lro("iam.googleapis.com", "operations/op1")["done"] is True

            with (
                patch.object(
                    client, "_api_call", return_value={"done": True, "error": {"code": 403, "message": "Denied"}}
                ),
                pytest.raises(RuntimeError, match="Denied"),
            ):
                client._wait_for_lro("iam.googleapis.com", "operations/fail")

            with (
                patch.object(client, "_api_call", return_value={"done": False}),
                patch("wif_bunker.gcp_client.time.monotonic", side_effect=[0, 0, 1000]),
                pytest.raises(TimeoutError, match="did not complete"),
            ):
                client._wait_for_lro("iam.googleapis.com", "operations/slow", timeout=10)

            # _wait_for_wif_resource: 404 -> CREATING -> ACTIVE, non-404 raises, timeout raises
            resp_404 = _mock_response(404)
            with patch.object(
                client,
                "_api_call",
                side_effect=[requests.HTTPError(response=resp_404), {"state": "CREATING"}, {"state": "ACTIVE"}],
            ):
                assert client._wait_for_wif_resource("https://iam.googleapis.com/v1/pool/1")["state"] == "ACTIVE"

            with (
                patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(500))),
                pytest.raises(requests.HTTPError),
            ):
                client._wait_for_wif_resource("https://iam.googleapis.com/v1/pool/1")

            with (
                patch.object(client, "_api_call", return_value={"state": "CREATING"}),
                patch("wif_bunker.gcp_client.time.monotonic", side_effect=[0, 0, 1000]),
                pytest.raises(TimeoutError, match="did not become ACTIVE"),
            ):
                client._wait_for_wif_resource("https://iam.googleapis.com/v1/pool/1", timeout=10)


class TestProjectAndServiceAccountLookups:
    def test_get_project_number_and_listings(self):
        with _make_client_with_token() as client:
            with patch.object(client, "_api_call", return_value={"projectNumber": "123456"}):
                assert client.get_project_number("my-project") == "123456"

            for code in (403, 404):
                with (
                    patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(code))),
                    pytest.raises(RuntimeError, match="--project-number"),
                ):
                    client.get_project_number("restricted")

            with (
                patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(500))),
                pytest.raises(requests.HTTPError),
            ):
                client.get_project_number("broken")

            with (
                patch.object(client, "_api_call", return_value={}),
                pytest.raises(RuntimeError, match="did not return a projectNumber"),
            ):
                client.get_project_number("empty")

            # list_projects & list_service_accounts
            with patch.object(
                client,
                "_api_call",
                return_value={"projects": [{"projectId": "p1", "name": "One"}, {"projectId": "p2"}]},
            ):
                assert client.list_projects() == [("p1", "One"), ("p2", "p2")]
            with patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(403))):
                assert client.list_projects() == []

            with patch.object(
                client,
                "_api_call",
                return_value={
                    "accounts": [
                        {"email": "a@p1.iam.gserviceaccount.com", "displayName": "App"},
                        {"email": "off@p1.iam.gserviceaccount.com", "disabled": True},
                    ]
                },
            ):
                assert client.list_service_accounts("p1") == [("a@p1.iam.gserviceaccount.com", "App")]
            with patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(403))):
                assert client.list_service_accounts("p1") == []

            # verify_service_account_exists
            with patch.object(client, "_api_call", return_value={"email": "a@p1.iam.gserviceaccount.com"}):
                client.verify_service_account_exists("a@p1.iam.gserviceaccount.com")
            with patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(403))):
                client.verify_service_account_exists("a@p1.iam.gserviceaccount.com")
            with (
                patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(404))),
                pytest.raises(RuntimeError, match="was not found"),
            ):
                client.verify_service_account_exists("missing@p1.iam.gserviceaccount.com")
            with (
                patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(500))),
                pytest.raises(requests.HTTPError),
            ):
                client.verify_service_account_exists("err@p1.iam.gserviceaccount.com")


class TestWifProvisioningAndIamBindings:
    def _cfg(self) -> WorkloadConfig:
        cfg = WorkloadConfig()
        cfg.project_id = "test-proj"
        cfg.pool_id = "bunker-wif-pool"
        cfg.provider_id = "bunker-oidc"
        cfg.issuer_uri = "https://wif-bunker.internal/bunker-oidc"
        return cfg

    def test_setup_wif_infrastructure_all_branches(self):
        jwks = {"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "alg": "ES256", "kid": "k1", "use": "sig"}]}
        cfg = self._cfg()

        with (
            _make_client_with_token() as client,
            patch.object(client, "_wait_for_lro"),
            patch.object(client, "_wait_for_wif_resource"),
        ):
            # 1) Create pool + create provider
            with patch.object(
                client, "_api_call_with_retry", side_effect=[{"name": "operations/pool"}, {"name": "operations/prov"}]
            ):
                assert client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=False) == "bunker-oidc"

            # 2) Reuse pool (never deletes sibling providers) + reuse provider PATCH in place
            with (
                patch.object(client, "_api_call") as mock_raw,
                patch.object(client, "_api_call_with_retry", return_value={"name": "operations/patch"}) as mock_retry,
            ):
                assert (
                    client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True, reuse_provider=True)
                    == "bunker-oidc"
                )
            mock_raw.assert_not_called()
            assert mock_retry.call_args.args[0] == "PATCH"

            # 3) Reuse provider 404 falls back to POST; reuse provider 500 re-raises
            resp_404 = _mock_response(404)
            with patch.object(
                client,
                "_api_call_with_retry",
                side_effect=[requests.HTTPError(response=resp_404), {"name": "operations/create"}],
            ):
                assert (
                    client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True, reuse_provider=True)
                    == "bunker-oidc"
                )

            with (
                patch.object(
                    client, "_api_call_with_retry", side_effect=requests.HTTPError(response=_mock_response(500))
                ),
                pytest.raises(requests.HTTPError),
            ):
                client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True, reuse_provider=True)

            # 4) Pool 409 (ACTIVE / GET 403 tolerated vs soft-deleted raises vs non-409 raises)
            resp_409 = _mock_response(409)
            with (
                patch.object(client, "_api_call", side_effect=requests.HTTPError(response=_mock_response(403))),
                patch.object(
                    client,
                    "_api_call_with_retry",
                    side_effect=[requests.HTTPError(response=resp_409), {"name": "operations/prov"}],
                ),
            ):
                assert client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=False) == "bunker-oidc"

            with (
                patch.object(client, "_api_call", return_value={"state": "DELETED"}),
                patch.object(client, "_api_call_with_retry", side_effect=requests.HTTPError(response=resp_409)),
                pytest.raises(RuntimeError, match="soft-deleted"),
            ):
                client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=False)

            with (
                patch.object(
                    client, "_api_call_with_retry", side_effect=requests.HTTPError(response=_mock_response(500))
                ),
                pytest.raises(requests.HTTPError),
            ):
                client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=False)

            # 5) Provider POST 409 ACTIVE patches in place; DELETED raises; non-409 raises
            with (
                patch.object(client, "_api_call", return_value={"state": "ACTIVE"}),
                patch.object(
                    client,
                    "_api_call_with_retry",
                    side_effect=[requests.HTTPError(response=resp_409), {"name": "operations/patch"}],
                ),
            ):
                assert client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True) == "bunker-oidc"

            with (
                patch.object(client, "_api_call", return_value={"state": "DELETED"}),
                patch.object(client, "_api_call_with_retry", side_effect=requests.HTTPError(response=resp_409)),
                pytest.raises(RuntimeError, match="soft-deleted"),
            ):
                client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True)

            with (
                patch.object(
                    client, "_api_call_with_retry", side_effect=requests.HTTPError(response=_mock_response(403))
                ),
                pytest.raises(requests.HTTPError),
            ):
                client.setup_wif_infrastructure(cfg, "123", jwks, reuse_pool=True)

    def test_apply_iam_bindings_sa_only_and_deleted_pruning(self):
        sa_email = "sa@other-proj.iam.gserviceaccount.com"
        wif_principal = (
            "principal://iam.googleapis.com/projects/123456/locations/global/"
            "workloadIdentityPools/bunker-wif-pool/subject/host-01"
        )
        with _make_client_with_token() as client:
            # 1) Direct WIF (--no-service-account) makes zero IAM mutations
            with patch.object(client, "_api_call_with_retry") as mock_retry:
                client.apply_iam_bindings("123456", "host-01", "bunker-wif-pool", sa_email=None)
            mock_retry.assert_not_called()

            # 2) None policy response + adds workloadIdentityUser on SA
            calls: list[tuple[str, str, dict | None]] = []

            def record_none(method, url, json_payload=None, **_kw):
                calls.append((method, url, json_payload))
                return None if "getIamPolicy" in url else {}

            with patch.object(client, "_api_call_with_retry", side_effect=record_none):
                client.apply_iam_bindings("123456", "host-01", "bunker-wif-pool", sa_email=sa_email)
            assert len(calls) == 2
            assert calls[1][2]["policy"]["bindings"] == [
                {"role": "roles/iam.workloadIdentityUser", "members": [wif_principal]}
            ]

            # 3) Skips setIamPolicy when already bound and no deleted principals
            calls.clear()
            with patch.object(
                client,
                "_api_call_with_retry",
                side_effect=lambda m, u, p=None, **_kw: (
                    calls.append((m, u, p))
                    or {"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": [wif_principal]}]}
                ),
            ):
                client.apply_iam_bindings("123456", "host-01", "bunker-wif-pool", sa_email=sa_email)
            assert len(calls) == 1

            # 4) Prunes deleted: principals from recreated WIF pool or SA
            calls.clear()
            stale_policy = {
                "bindings": [
                    {
                        "role": "roles/iam.workloadIdentityUser",
                        "members": [
                            "deleted:principal://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/bunker-wif-pool/subject/old?uid=99",
                            wif_principal,
                        ],
                    },
                    {
                        "role": "roles/viewer",
                        "members": [f"deleted:serviceAccount:{sa_email}?uid=11"],
                    },
                ]
            }
            with patch.object(
                client,
                "_api_call_with_retry",
                side_effect=lambda m, u, p=None, **_kw: calls.append((m, u, p)) or stale_policy,
            ):
                client.apply_iam_bindings("123456", "host-01", "bunker-wif-pool", sa_email=sa_email)
            assert len(calls) == 2
            written_bindings = calls[1][2]["policy"]["bindings"]
            assert written_bindings == [{"role": "roles/iam.workloadIdentityUser", "members": [wif_principal]}]
