"""GCP API client: OAuth browser flow, ADC credentials, and REST helpers."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import logging
import random
import secrets
import threading
import time
import urllib.parse
import webbrowser
from typing import Any, ClassVar

import google.auth
import requests
from google.auth.transport.requests import Request as GoogleAuthRequest

from wif_bunker.config import API_RETRY_TIMEOUT_SECONDS, LRO_TIMEOUT_SECONDS, MAX_BACKOFF_SECONDS

logger = logging.getLogger(__name__)


class GCPClient:
    """Thread-safe GCP API client.

    Supports two authentication modes:
    - **3-legged OAuth** (default): Opens a browser for user consent.
    - **ADC** (``use_adc=True``): Uses Application Default Credentials,
      e.g. from ``google-github-actions/auth`` or ``gcloud auth``.
    """

    # Default OAuth client for this tool.  Users can override with
    # --client-secrets-file pointing to their own Desktop OAuth client.
    _DEFAULT_CLIENT_ID = "284409941921-t4ukaudpiagsbl51t3adqtkgb30gu93o.apps.googleusercontent.com"
    _DEFAULT_CLIENT_SECRET = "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"
    _OAUTH_SCOPES: ClassVar[list[str]] = [
        # Read-only project lookup & listing (never creates projects or modifies project IAM)
        "https://www.googleapis.com/auth/cloudplatformprojects.readonly",
        # WIF pools/providers, service account lookup & SA-level workloadIdentityUser binding
        "https://www.googleapis.com/auth/iam",
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
    ]

    def __init__(
        self,
        *,
        use_adc: bool = False,
        client_secrets_file: str | None = None,
    ) -> None:
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        self._token_lock = threading.Lock()

        if use_adc:
            try:
                self._credentials, _ = google.auth.default(
                    scopes=self._OAUTH_SCOPES,
                )
            except google.auth.exceptions.DefaultCredentialsError as exc:
                raise RuntimeError(
                    "No Google credentials found.  Run "
                    "`gcloud auth application-default login` or set "
                    "GOOGLE_APPLICATION_CREDENTIALS."
                ) from exc
            self._auth_request = GoogleAuthRequest()
            try:
                self._credentials.refresh(self._auth_request)
            except google.auth.exceptions.OAuthError as exc:
                raise RuntimeError(
                    f"WIF token exchange failed: {exc}\n"
                    "The WIF pool or provider may not exist, may be "
                    "disabled, or may have been recently deleted."
                ) from exc
            except google.auth.exceptions.RefreshError as exc:
                raise RuntimeError(
                    f"Failed to refresh Google credentials: {exc}\n"
                    "Check that your credentials are valid and not revoked."
                ) from exc
            except google.auth.exceptions.TransportError as exc:
                raise RuntimeError(
                    f"Network error during authentication: {exc}\n"
                    "Check your internet connectivity and firewall settings."
                ) from exc
            self._token = None
            # Log the identity we're authenticated as.
            identity = getattr(self._credentials, "service_account_email", None) or getattr(
                self._credentials, "signer_email", None
            )
            if not identity:
                # For user credentials, check tokeninfo.
                try:
                    info = self.session.get(
                        "https://oauth2.googleapis.com/tokeninfo",
                        params={"access_token": self._credentials.token},
                    ).json()
                    identity = info.get("email", "unknown")
                except Exception:
                    logger.debug("Failed to get email from ADC token", exc_info=True)
                    identity = "unknown"
            logger.info("Authenticated via Application Default Credentials as: %s", identity)
        else:
            self._credentials = None
            self._token = self._oauth_user_token(client_secrets_file)

    def _oauth_user_token(self, client_secrets_file: str | None) -> str:
        """3-legged OAuth flow — returns a short-lived access token.

        1. Starts a local redirect server on a random port.
        2. Opens the browser to Google's consent page.
        3. If the redirect works, captures the code automatically.
        4. If it fails (SSH, firewall), the user pastes the redirect URL.
        5. Exchanges the code for an access token with access_type=online
           (no refresh token stored).
        """
        # Load OAuth client config.
        if client_secrets_file:
            with open(client_secrets_file, encoding="utf-8") as cfg_file:
                client_config = json.load(cfg_file)
            installed = client_config.get("installed", client_config.get("web", {}))
            client_id = installed["client_id"]
            client_secret = installed.get("client_secret", "")
        else:
            client_id = self._DEFAULT_CLIENT_ID
            client_secret = self._DEFAULT_CLIENT_SECRET

        # CSRF protection + PKCE (RFC 7636).
        state = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)  # 43-128 chars
        code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
        auth_code = None

        # Start a local redirect server on a random port.
        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self_handler):  # pylint: disable=invalid-name,no-self-argument
                """Handle the OAuth redirect callback."""
                nonlocal auth_code
                query_string = urllib.parse.parse_qs(
                    urllib.parse.urlparse(self_handler.path).query,
                )
                if query_string.get("state", [None])[0] == state:
                    auth_code = query_string.get("code", [None])[0]
                self_handler.send_response(200)
                self_handler.send_header("Content-Type", "text/html")
                self_handler.end_headers()
                self_handler.wfile.write(
                    b"<h2>Authorization complete.</h2><p>You may close this window and return to the terminal.</p>"
                )

            def log_message(self_handler, *args):  # pylint: disable=no-self-argument,arguments-differ
                pass  # Suppress request logging.

        server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = server.server_address[1]
        redirect_uri = f"http://localhost:{port}"

        # Build the authorization URL with PKCE.
        auth_params = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": " ".join(self._OAUTH_SCOPES),
                "state": state,
                "access_type": "online",  # No refresh token.
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{auth_params}"

        # Google Workspace orgs may block untrusted OAuth apps (OWL).
        # Prompt the admin to allowlist the client ID before proceeding.
        logger.info("=" * 70)
        logger.info("If you are using a Google Workspace account, you may need to")
        logger.info("allowlist WIF Bunker's OAuth client before you can authorize.")
        logger.info("")
        logger.info("  1. Open the Admin Console API Controls page:")
        logger.info("     https://admin.google.com/ac/owl")
        logger.info("  2. Click 'Add app' → 'OAuth App Name Or Client ID'")
        logger.info("  3. Search for client ID:")
        logger.info("     %s", client_id)
        logger.info("  4. Select 'WIF Bunker' and set access to 'Trusted'")
        logger.info("")
        logger.info("Consumer Gmail accounts can skip this step.")
        logger.info("=" * 70)
        input("Press Enter to open the browser for authorization...")
        logger.info("")
        logger.info("Opening browser for authorization...")
        logger.info("If the browser doesn't open, visit this URL:")
        logger.info("  %s", auth_url)
        logger.info("")
        logger.info(
            "If you see a 'page not found' error after authorizing,\n"
            "    copy the FULL URL from the address bar and paste it here.\n"
            "    You can also paste just the authorization code."
        )

        # Try to open the browser.
        try:
            webbrowser.open(auth_url)
        except Exception:
            logger.debug("Failed to open web browser", exc_info=True)

        # Wait for the auth code from either source:
        #   1. Local server catches the redirect automatically
        #   2. User pastes the redirect URL into stdin
        # Two daemon threads race; whichever gets the code first wins.
        code_event = threading.Event()

        def _serve_until_code():
            nonlocal auth_code
            server.timeout = 1
            while not code_event.is_set():
                server.handle_request()

        def _read_stdin_for_code():
            nonlocal auth_code
            while not code_event.is_set():
                try:
                    pasted = input().strip()
                except (EOFError, OSError):
                    return
                if pasted and not code_event.is_set():
                    # Accept either a full redirect URL or a raw code.
                    if "code=" in pasted:
                        query_string = urllib.parse.parse_qs(
                            urllib.parse.urlparse(pasted).query,
                        )
                        code_list = query_string.get("code")
                        if code_list:
                            auth_code = code_list[0]
                            code_event.set()
                            return
                    elif pasted.startswith("4/"):
                        # Raw Google auth codes start with "4/"
                        auth_code = pasted
                        code_event.set()
                        return

        # Patch the handler to signal the event when code is captured.
        orig_do_get = _RedirectHandler.do_GET

        def _signaling_do_get(self_handler):  # pylint: disable=invalid-name
            orig_do_get(self_handler)
            if auth_code:
                code_event.set()

        _RedirectHandler.do_GET = _signaling_do_get  # pylint: disable=invalid-name

        server_thread = threading.Thread(target=_serve_until_code, daemon=True)
        stdin_thread = threading.Thread(target=_read_stdin_for_code, daemon=True)
        server_thread.start()
        stdin_thread.start()

        code_event.wait()  # Blocks until either thread captures the code.
        server.server_close()

        if not auth_code:
            raise RuntimeError("Failed to obtain authorization code.")

        # Exchange the code for an access token (no refresh token).
        token_resp = requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": auth_code,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
            timeout=60,
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()

        access_token = token_data["access_token"]
        logger.info("    Authenticated successfully (token expires in %ss).", token_data.get("expires_in", "?"))
        return access_token

    def __enter__(self) -> GCPClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.session.close()

    # --- Retry-related constants ---
    # HTTP status codes that are always safe to retry (server-side transient errors).
    _RETRYABLE_STATUS_CODES: ClassVar[set[int]] = {429, 500, 502, 503}
    # HTTP status codes that indicate propagation delay (retry only when expected).
    _PROPAGATION_STATUS_CODES: ClassVar[set[int]] = {403, 404}

    def _api_call(
        self,
        method: str,
        url: str,
        json_payload: dict | None = None,
    ) -> dict | None:
        """Make a single authenticated GCP API call — no retries."""
        if self._credentials:
            # ADC mode — auto-refresh and apply credentials.
            self._credentials.refresh(self._auth_request)
            headers = {}
            self._credentials.apply(headers)
        else:
            # OAuth mode — use the static short-lived token.
            headers = {"Authorization": f"Bearer {self._token}"}
        res = self.session.request(method, url, json=json_payload, headers=headers)
        res.raise_for_status()
        return res.json() if res.content else None

    def _api_call_with_retry(
        self,
        method: str,
        url: str,
        json_payload: dict | None = None,
        *,
        retry_on_propagation: bool = False,
        timeout: int = API_RETRY_TIMEOUT_SECONDS,
    ) -> dict | None:
        """Unified retry wrapper around _api_call with exponential backoff + jitter.

        Retries on:
          - HTTP 429, 500, 502, 503 (always)
          - HTTP 403, 404 (only when ``retry_on_propagation=True``)
          - ConnectionError / ConnectionResetError (transient network)

        Never retries:
          - google.auth TransportError (TLS / STS handshake — permanent)
          - Other 4xx client errors (permanent)

        Backoff: ``min(2 ** attempt, MAX_BACKOFF) + random(0, 1)``
        Timeout: ``timeout`` seconds total (default 15 minutes).
        """
        api_label = url.split("//")[-1] if "//" in url else url
        deadline = time.monotonic() + timeout
        attempt = 0
        while True:
            try:
                return self._api_call(method, url, json_payload)
            except requests.exceptions.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else None
                retryable = status in self._RETRYABLE_STATUS_CODES
                if not retryable and retry_on_propagation:
                    resp_text = getattr(exc.response, "text", "") or ""
                    is_sa_propagation = (
                        status == 400 and isinstance(resp_text, str) and "does not exist" in resp_text.lower()
                    )
                    retryable = status in self._PROPAGATION_STATUS_CODES or is_sa_propagation
                if retryable and time.monotonic() < deadline:
                    sleep_time = min(2**attempt, MAX_BACKOFF_SECONDS) + random.uniform(0, 1)
                    label = (
                        "propagation" if (status in self._PROPAGATION_STATUS_CODES or status == 400) else "transient"
                    )
                    logger.info(
                        "    Waiting for %s (HTTP %s), retrying in %.1fs... [%s %s]",
                        label,
                        status,
                        sleep_time,
                        method,
                        api_label,
                    )
                    time.sleep(sleep_time)
                    attempt += 1
                    continue
                # Permanent error or timeout exhausted — let it propagate.
                raise
            except (requests.exceptions.ConnectionError, OSError) as exc:
                # Transient network errors — retry. Note: google.auth TransportError
                # is NOT caught here; it will propagate immediately.
                if time.monotonic() < deadline:
                    sleep_time = min(2**attempt, MAX_BACKOFF_SECONDS) + random.uniform(0, 1)
                    logger.warning(
                        "    Connection error, retrying in %.1fs: %s [%s %s]",
                        sleep_time,
                        exc,
                        method,
                        api_label,
                    )
                    time.sleep(sleep_time)
                    attempt += 1
                    continue
                raise

    def _wait_for_lro(
        self,
        api_domain: str,
        op_name: str,
        timeout: int = LRO_TIMEOUT_SECONDS,
    ) -> dict:
        """Polls a Long-Running Operation until done, with graduated backoff.

        Backoff: 2s → 4s → 8s → ... capped at 15s, with jitter.
        Raises RuntimeError if the completed operation contains an error
        (e.g. quota exceeded, permission denied).
        """
        url = f"https://{api_domain}/v1/{op_name}"
        deadline = time.monotonic() + timeout
        attempt = 0
        while time.monotonic() < deadline:
            op_data = self._api_call("GET", url)
            if op_data and op_data.get("done"):
                if "error" in op_data:
                    err = op_data["error"]
                    code = err.get("code", "?")
                    msg = err.get("message", "unknown error")
                    raise RuntimeError(f"LRO {op_name} failed (code {code}): {msg}")
                return op_data
            sleep_time = min(2**attempt, 15) + random.uniform(0, 0.5)
            time.sleep(sleep_time)
            attempt += 1
        raise TimeoutError(f"LRO {op_name} did not complete within {timeout}s")

    def _wait_for_wif_resource(
        self,
        url: str,
        timeout: int = API_RETRY_TIMEOUT_SECONDS,
    ) -> dict:
        """Polls a WIF resource until it reaches ACTIVE state.

        Uses exponential backoff with jitter, time-based timeout.
        """
        api_label = url.split("//")[-1] if "//" in url else url
        deadline = time.monotonic() + timeout
        attempt = 0
        while time.monotonic() < deadline:
            try:
                data = self._api_call("GET", url)
            except requests.exceptions.HTTPError as exc:
                if exc.response is not None and exc.response.status_code == 404:
                    sleep_time = min(2**attempt, MAX_BACKOFF_SECONDS) + random.uniform(0, 1)
                    logger.debug(
                        "WIF resource not found yet, retrying in %.1fs [GET %s]",
                        sleep_time,
                        api_label,
                    )
                    time.sleep(sleep_time)
                    attempt += 1
                    continue
                raise
            if data and data.get("state") == "ACTIVE":
                return data
            sleep_time = min(2**attempt, MAX_BACKOFF_SECONDS) + random.uniform(0, 1)
            logger.debug(
                "WIF resource not ACTIVE yet, retrying in %.1fs [GET %s]",
                sleep_time,
                api_label,
            )
            time.sleep(sleep_time)
            attempt += 1
        raise TimeoutError(f"WIF resource at {url} did not become ACTIVE within {timeout}s")

    def get_project_number(self, project_id: str) -> str:
        """Look up the numeric project number for an existing GCP project."""
        project_url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{project_id}"
        try:
            data = self._api_call("GET", project_url)
        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "?"
            if status in (403, 404):
                raise RuntimeError(
                    f"Cannot access GCP project '{project_id}' (HTTP {status}). "
                    "Ensure the project already exists and your account has 'resourcemanager.projects.get', "
                    "or pass '--project-number <NUMBER>' if project metadata access is restricted."
                ) from exc
            raise
        if not data or not data.get("projectNumber"):
            raise RuntimeError(f"GCP project '{project_id}' did not return a projectNumber.")
        return str(data["projectNumber"])

    def list_projects(self, page_size: int = 50) -> list[tuple[str, str]]:
        """List active GCP projects visible to the caller as ``[(project_id, name), ...]``."""
        url = (
            "https://cloudresourcemanager.googleapis.com/v1/projects"
            f"?filter=lifecycleState%3AACTIVE&pageSize={int(page_size)}"
        )
        try:
            data = self._api_call("GET", url) or {}
        except requests.exceptions.HTTPError:
            return []
        projects = data.get("projects", [])
        return [
            (str(p["projectId"]), str(p.get("name") or p["projectId"]))
            for p in projects
            if isinstance(p, dict) and p.get("projectId")
        ]

    def list_service_accounts(self, project_id: str) -> list[tuple[str, str]]:
        """List enabled service accounts in *project_id* as ``[(email, display_name), ...]``."""
        url = f"https://iam.googleapis.com/v1/projects/{project_id}/serviceAccounts?pageSize=100"
        try:
            data = self._api_call("GET", url) or {}
        except requests.exceptions.HTTPError:
            return []
        accounts = data.get("accounts", [])
        return [
            (str(sa["email"]), str(sa.get("displayName") or ""))
            for sa in accounts
            if isinstance(sa, dict) and sa.get("email") and not sa.get("disabled")
        ]

    def verify_service_account_exists(self, sa_email: str) -> None:
        """Verify *sa_email* exists (tolerating 403 when caller lacks ``serviceAccounts.get``)."""
        url = f"https://iam.googleapis.com/v1/projects/-/serviceAccounts/{sa_email}"
        try:
            self._api_call("GET", url)
        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status == 404:
                raise RuntimeError(
                    f"Service account '{sa_email}' was not found. "
                    "Create the service account in Google Cloud first, then run 'wif-bunker setup'."
                ) from exc
            if status == 403:
                logger.debug("Caller lacks iam.serviceAccounts.get on %s; continuing.", sa_email)
                return
            raise

    def setup_wif_infrastructure(
        self,
        config: Any,
        project_number: str,
        jwks: dict[str, Any],
        *,
        reuse_pool: bool = False,
        reuse_provider: bool = False,
    ) -> str:
        """Create or reuse WIF Pool and Static-JWKS OIDC WIF Provider."""
        iam_base = "iam.googleapis.com"
        pool_res_url = (
            f"https://{iam_base}/v1/projects/{project_number}/locations/global/workloadIdentityPools/{config.pool_id}"
        )
        provider_res_url = f"{pool_res_url}/providers/{config.provider_id}"

        if reuse_pool:
            logger.info("    Reusing WIF pool: %s", config.pool_id)
        else:
            logger.info("    Ensuring WIF Pool: %s", config.pool_id)
            try:
                pool_op = self._api_call_with_retry(
                    "POST",
                    f"https://{iam_base}/v1/projects/{project_number}"
                    f"/locations/global/workloadIdentityPools"
                    f"?workloadIdentityPoolId={config.pool_id}",
                    {"displayName": "WIF Bunker Pool", "disabled": False},
                    retry_on_propagation=True,
                )
                self._wait_for_lro(iam_base, pool_op["name"])
            except requests.exceptions.HTTPError as exc:
                if exc.response is not None and exc.response.status_code == 409:
                    logger.info("    Pool already exists: %s", config.pool_id)
                    try:
                        pool_data = self._api_call("GET", pool_res_url)
                        pool_state = pool_data.get("state", "UNKNOWN") if pool_data else "UNKNOWN"
                        if pool_state != "ACTIVE":
                            raise RuntimeError(
                                f"WIF pool '{config.pool_id}' exists but is in "
                                f"state '{pool_state}' (likely soft-deleted).  "
                                f"GCP retains deleted pools for 30 days.  Use a "
                                f"different pool name with --create-pool=<name> "
                                f"or wait for the deletion to complete."
                            ) from exc
                    except requests.exceptions.HTTPError:
                        pass
                else:
                    raise
            self._wait_for_wif_resource(pool_res_url)

        audience_url = (
            f"https://iam.googleapis.com/projects/{project_number}"
            f"/locations/global/workloadIdentityPools/{config.pool_id}"
            f"/providers/{config.provider_id}"
        )
        provider_payload = {
            "displayName": "WIF Bunker OIDC Provider",
            "oidc": {
                "issuerUri": config.issuer_uri,
                "allowedAudiences": [audience_url],
                "jwksJson": json.dumps(jwks),
            },
            "attributeMapping": {
                "google.subject": "assertion.sub",
            },
        }
        patch_url = (
            f"{provider_res_url}"
            "?updateMask=displayName,oidc.issuerUri,oidc.allowedAudiences,oidc.jwksJson,attributeMapping"
        )

        if reuse_provider:
            logger.info("    Updating existing WIF OIDC Provider in place: %s", config.provider_id)
            try:
                prov_op = self._api_call_with_retry(
                    "PATCH",
                    patch_url,
                    provider_payload,
                    retry_on_propagation=False,
                )
                self._wait_for_lro(iam_base, prov_op["name"])
                self._wait_for_wif_resource(provider_res_url)
                return config.provider_id
            except requests.exceptions.HTTPError as exc:
                if exc.response is not None and exc.response.status_code == 404:
                    logger.info("    Provider %s not found; creating it...", config.provider_id)
                else:
                    raise

        logger.info("    Creating WIF OIDC Provider: %s", config.provider_id)
        try:
            prov_op = self._api_call_with_retry(
                "POST",
                f"{pool_res_url}/providers?workloadIdentityPoolProviderId={config.provider_id}",
                provider_payload,
                retry_on_propagation=True,
            )
        except requests.exceptions.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 409:
                prov_data = self._api_call("GET", provider_res_url)
                prov_state = prov_data.get("state", "UNKNOWN") if prov_data else "UNKNOWN"
                if prov_state != "ACTIVE":
                    raise RuntimeError(
                        f"WIF provider '{config.provider_id}' exists in state '{prov_state}' "
                        "(likely soft-deleted). GCP retains deleted providers for 30 days. "
                        "Use a different ID with --create-provider=<name> or wait for deletion."
                    ) from exc
                logger.info("    Provider already exists (ACTIVE); updating JWKS in place...")
                prov_op = self._api_call_with_retry(
                    "PATCH",
                    patch_url,
                    provider_payload,
                    retry_on_propagation=True,
                )
            else:
                raise
        self._wait_for_lro(iam_base, prov_op["name"])
        self._wait_for_wif_resource(provider_res_url)
        return config.provider_id

    def apply_iam_bindings(
        self,
        project_number: str,
        workload_cn: str,
        pool_id: str,
        *,
        sa_email: str | None = None,
    ) -> None:
        """Grant ``roles/iam.workloadIdentityUser`` on *sa_email* to the WIF principal.

        Never modifies project-level IAM policy, keeping WIF Bunker compatible with
        least-privilege enterprise environments where users only hold permissions on
        their WIF pool and target service account.
        """
        wif_principal = (
            f"principal://iam.googleapis.com/projects/{project_number}"
            f"/locations/global/workloadIdentityPools/{pool_id}"
            f"/subject/{workload_cn}"
        )
        if not sa_email:
            logger.info("    Direct WIF mode (--no-service-account); skipping service account IAM binding.")
            logger.info("    Grant resource access to federated principal: %s", wif_principal)
            return

        iam_base = "iam.googleapis.com"
        sa_iam_url = f"https://{iam_base}/v1/projects/-/serviceAccounts/{sa_email}:setIamPolicy"
        sa_policy = self._api_call_with_retry(
            "POST",
            sa_iam_url.replace(":setIamPolicy", ":getIamPolicy"),
            retry_on_propagation=True,
        )
        if sa_policy is None:
            sa_policy = {}

        sa_pruned = False
        for binding in sa_policy.get("bindings", []):
            old_members = binding.get("members", [])
            new_members = [m for m in old_members if not (m.startswith("deleted:") and sa_email in m)]
            if len(new_members) != len(old_members):
                sa_pruned = True
                binding["members"] = new_members
        sa_policy["bindings"] = [b for b in sa_policy.get("bindings", []) if b.get("members")]

        sa_role = "roles/iam.workloadIdentityUser"
        has_binding = any(
            b.get("role") == sa_role and not b.get("condition") and wif_principal in b.get("members", [])
            for b in sa_policy.get("bindings", [])
        )
        if sa_pruned or not has_binding:
            if not has_binding:
                sa_policy.setdefault("bindings", []).append({"role": sa_role, "members": [wif_principal]})
            self._api_call_with_retry("POST", sa_iam_url, {"policy": sa_policy}, retry_on_propagation=True)
        else:
            logger.info("    SA IAM binding already present for %s", wif_principal)
