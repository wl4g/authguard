"""Email ownership, official Turnstile test keys, real SMTP and mandatory MFA."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import smtplib
import ssl
import time
import uuid

from playwright.sync_api import expect, sync_playwright
import yaml

from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthnProtocolVerifier
from verifier.authn.standalone.account import AccountEnrollment, AuthenticatorAppTotpOracle


class E2ES25AccountRegistrationVerifier(AuthnProtocolVerifier):
    scenario_id = "25"
    title = "Public registration (official Turnstile test keys), TLS SMTP and secure invitations"

    def verifier(self, context):
        return self.execute(self.run)

    def run(self):
        self.unique = uuid.uuid4().hex
        self.created = set()
        try:
            self.step("REG-01..03: verify authenticated TLS SMTP and HTTPS mailbox isolation", self.smtp)
            self.step("REG-04..09: validate official Turnstile test tokens, email ownership and MFA", self.public)
            self.step("REG-10: reject official Turnstile test failures and mismatched actions", self.bot_rejection)
            self.step("REG-11..18: administrator authorization, one-use invitation, expiry and revocation", self.invitations)
            self.step("REG-19..22: reject disabled/WORKLOAD owners and preserve existing credentials", self.owners)
            self.step("REG-23..28: independently disable registration modes and reject outstanding links", self.modes)
            self.step("REG-29..30: distinguish real client peers through standard forwarding headers", self.forwarded_clients)
            self.step("REG-31..34: persist independent email/IP locks, ignore forged forwarding headers", self.limits)
        finally:
            with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                client = AccountEnrollment(self, port)
                for principal in self.created:
                    status, _, _ = client.request("/api/v1/principals/" + principal, None, admin=True, method="DELETE")
                    assert status in (204, 404), status

    def email(self, purpose):
        return f"registration-{purpose}-{self.unique}@example.net"

    def track(self, invitation):
        self.created.add(invitation["principal"]["id"])
        return invitation

    def smtp(self):
        settings = E2EOtherDefinitions.values(self.infrastructure.environment)["mailpit"]
        with self._forward_service("mailpit", 1025) as port:
            with smtplib.SMTP("127.0.0.1", port, timeout=15) as connection:
                assert connection.ehlo()[0] == 250
                assert connection.has_extn("starttls")
                assert connection.docmd("AUTH", "PLAIN")[0] in (530, 538), "SMTP accepted authentication before TLS"
                assert connection.mail("unverified@example.net")[0] == 530
                connection.starttls(context=self.tls_context())
                assert connection.ehlo()[0] == 250
                assert connection.login(settings["username"], settings["password"])[0] == 235
                assert connection.noop()[0] == 250
            with smtplib.SMTP("127.0.0.1", port, timeout=15) as connection:
                try:
                    connection.starttls(context=ssl.create_default_context())
                except ssl.SSLCertVerificationError:
                    pass
                else:
                    raise AssertionError("SMTP accepted an untrusted certificate")
        with self._forward_service("mailpit", 8025) as port:
            status, body = self._http(port, "mailpit", "/api/v1/messages")
            assert status == 401, (status, body)
        self.details.append("Mailpit is a real TLS-required SMTP server; rejects AUTH and message DATA before STARTTLS, and mailbox APIs require HTTPS plus credentials.")

    def bot_rejection(self):
        policies = [
            {"public": {"turnstile": {"secret_key": "2x0000000000000000000000000000000AA"}}},
            {"public": {"turnstile": {"action": "registration"}}},
        ]
        for index, policy in enumerate(policies):
            with self.registration_policy(policy):
                with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                    client = AccountEnrollment(self, port)
                    status, result, headers = client.request("/auth/password/register", {
                        "email": self.email(f"bot-rejection-{index}"),
                        "turnstileToken": "negative-cf-proof-" + uuid.uuid4().hex,
                    })
                    assert status == 403 and result["code"] == "captcha_failed", (status, result)
                    assert "Set-Cookie" not in headers
        self.details.append("Real HTTPS Siteverify rejection and a successful verdict with the wrong action both fail closed; official test keys are confined to fixture configuration.")

    def public(self):
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            client = AccountEnrollment(self, port)
            for body, expected in [
                ({"email": self.email("invalid"), "turnstileToken": ""}, 403),
                ({"email": self.email("invalid"), "turnstileToken": "x" * 2049}, 403),
                ({"email": "not-an-email", "turnstileToken": ""}, 400),
                ({"email": self.email("forged"), "principalId": "attacker"}, 422),
            ]:
                status, result, _ = client.request("/auth/password/register", body)
                assert status == expected and "principal" not in result, (status, result)
            email = self.email("public")
            # Official dummy keys still call Cloudflare over verified HTTPS; no local Siteverify mock.
            status, result, headers = self.public_form(port, email)
            assert status == 202, (status, result)
            assert "Set-Cookie" not in headers and "principal" not in result
            assert self.postgres_scalar(f"SELECT count(*) FROM iam_credential WHERE credential_key='{email}';") == "0"
            code = client.email_code(email)
            for _ in range(2):
                status, info, headers = client.request("/auth/password/activation/info", {"code": code})
                assert status == 200 and info["email"] == email
                assert headers.get("Cache-Control") == "no-store"
                assert 3580 <= info["expiresAt"] - int(time.time()) <= 3600
            status, _, _ = client.request("/auth/password/activation/challenge", {"code": code, "password": "short", "displayName": "Public user"})
            assert status == 400
            challenge = client.challenge(code, "public registration secure password", "Public user")
            status, _, headers = client.request("/auth/password/verify", {"login": email, "password": "public registration secure password"})
            assert status == 401 and "Set-Cookie" not in headers
            status, result, _ = client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": "000000000"})
            assert status == 400
            counter = AuthenticatorAppTotpOracle.counter() - 1
            status, result, headers = client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": AuthenticatorAppTotpOracle.code(challenge["secret"], counter)})
            assert status == 200 and result["principal"]["amr"] == ["pwd", "otp"], (status, result)
            assert "accessToken" not in result and "access_token" not in result
            self.created.add(result["principal"]["principalId"])
            self.public_principal = result["principal"]["principalId"]
            self.public_email, self.public_secret, self.public_counter = email, challenge["secret"], counter
            assert client.request("/auth/password/activation/info", {"code": code})[0] == 400
            assert client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": "123456"})[0] == 400
            status, result, _ = client.request("/auth/password/register", {"email": self.email("replayed-bot"), "turnstileToken": "XXXX.DUMMY.TOKEN.XXXX"})
            assert status == 403 and result["code"] == "captcha_failed"
            self.details.append("Cloudflare official test-key Siteverify succeeded over HTTPS, TLS SMTP delivered an opaque fragment proof, reading the proof did not consume it, and password plus verified TOTP atomically activated a new canonical Principal.")

    def public_form(self, port, email):
        origin = f"https://{E2EOtherDefinitions.AUTHN_HOST}:8082"
        settings = {
            "headless": True,
            "executable_path": os.getenv("AUTHGUARD_BROWSER_EXECUTABLE"),
            "channel": os.getenv("AUTHGUARD_BROWSER_CHANNEL") or None,
            "args": [
                "--ignore-certificate-errors-spki-list=" + self.tls_spki,
                f"--host-resolver-rules=MAP {E2EOtherDefinitions.AUTHN_HOST}:8082 127.0.0.1:{port}",
            ],
        }
        if proxy := os.getenv("HTTPS_PROXY"):
            settings["proxy"] = {"server": proxy, "bypass": "*.customer-growth.local,localhost,127.0.0.1"}
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**settings)
            try:
                context = browser.new_context(locale="en-US", viewport={"width": 1440, "height": 1000})
                page = context.new_page()
                events = []
                page.on("pageerror", lambda error: events.append({"event": "pageerror", "message": str(error)}))
                page.on("requestfailed", lambda outgoing: events.append({"event": "requestfailed", "url": outgoing.url.split("?")[0], "error": outgoing.failure}))
                page.on("console", lambda message: events.append({"event": "console", "type": message.type, "message": message.text}) if message.type == "error" else None)
                page.goto(origin + "/auth/register", wait_until="domcontentloaded")
                page.get_by_test_id("registration-email").fill(email)
                expect(page.get_by_test_id("registration-submit")).to_be_enabled(timeout=60000)
                page.get_by_test_id("theme-dark").click()
                page.get_by_test_id("locale-zh_CN").click()
                expect(page.get_by_role("heading", name="创建账号", exact=True)).to_be_visible()
                expect(page.get_by_test_id("registration-submit")).to_be_enabled(timeout=30000)
                evidence = self.evidence_path("REG-public", "registration-desktop-dark-chinese", "png")
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence("REG-public", "Desktop registration, dark Chinese", "image/png", evidence)
                page.get_by_test_id("locale-en_US").click()
                page.get_by_test_id("theme-light").click()
                expect(page.get_by_test_id("registration-submit")).to_be_enabled(timeout=30000)
                for width in (1440, 320, 390):
                    page.set_viewport_size({"width": width, "height": 1000})
                    page.wait_for_function("document.documentElement.scrollWidth <= innerWidth", timeout=10000)
                    expect(page.get_by_test_id("registration-submit")).to_be_enabled(timeout=30000)
                    evidence = self.evidence_path("REG-public", f"real-turnstile-registration-{width}", "png")
                    page.screenshot(path=str(evidence), full_page=True)
                    self.record_evidence("REG-public", f"Public registration {width}px", "image/png", evidence)
                with page.expect_response(lambda response: response.url.endswith("/auth/password/register")) as completed:
                    page.get_by_test_id("registration-submit").click()
                response = completed.value
                status, result = response.status, response.json()
                headers = {key.title(): value for key, value in response.all_headers().items()}
                if status == 202:
                    expect(page.get_by_test_id("registration-complete")).to_be_visible()
                return status, result, headers
            except Exception:
                evidence = self.evidence_path("REG-public", "registration-browser-failure", "png")
                page.screenshot(path=str(evidence), full_page=True)
                self.record_evidence("REG-public", "Registration browser failure", "image/png", evidence)
                diagnostics = self.evidence_path("REG-public", "registration-browser-diagnostics", "json")
                diagnostics.write_text(json.dumps({"events": events, "url": page.url, "body": page.locator("body").inner_text(), "widget": page.evaluate("""() => ({container:document.querySelector('[data-testid=registration-turnstile]')?.outerHTML,frames:[...document.querySelectorAll('iframe')].map(frame=>({src:frame.src,width:frame.getBoundingClientRect().width,height:frame.getBoundingClientRect().height}))})""")}, indent=2))
                self.record_evidence("REG-public", "Browser diagnostics", "application/json", diagnostics)
                raise
            finally:
                browser.close()

    def invitations(self):
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            client = AccountEnrollment(self, port)
            body = {"email": self.email("invited"), "display_name": "Invited primary"}
            status, _, _ = client.request("/auth/management/api/v1/principal-invitations", body)
            assert status == 401
            assert client.request("/api/v1/principal-invitations", body | {"email": "invalid"}, admin=True)[0] == 400
            provisioned = self.track(client.invite(self.email("preprovisioned"), "Pre-provisioned user"))
            assert client.request("/api/v1/principal-invitations/" + provisioned["challenge_id"], None, admin=True, method="DELETE")[0] == 204
            existing = client.invite(self.email("preprovisioned"), "Must not rename", provisioned["principal"]["id"])
            assert existing["principal"] == provisioned["principal"]
            client.activate(existing, "pre-provisioned secure password", "Recipient display name")
            status, after, _ = client.request("/api/v1/principals/" + provisioned["principal"]["id"], None, admin=True, method="GET")
            assert status == 200 and after == provisioned["principal"]
            invitation = self.track(client.invite(body["email"], body["display_name"]))
            code = client.code(invitation)
            assert len(code) == 43 and "?" not in invitation["invitation_url"]
            key = self.activation_key(hashlib.sha256(code.encode()).hexdigest())
            assert 3580 <= int(self.redis("TTL", key)) <= 3600
            cached = json.loads(self.redis("GET", key))
            assert cached["principal_id"] == invitation["principal"]["id"] and code not in json.dumps(cached)
            assert client.request("/auth/password/activation/info", {"code": code[:-1] + ("A" if code[-1] != "A" else "B")})[0] == 400
            challenge = client.challenge(code, "invitation primary secure password", body["display_name"])
            wrong = AuthenticatorAppTotpOracle.code(challenge["secret"])
            wrong = wrong[:-1] + str((int(wrong[-1]) + 1) % 10)
            status, _, headers = client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": wrong})
            assert status == 401 and "Set-Cookie" not in headers
            assert client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": AuthenticatorAppTotpOracle.code(challenge["secret"])})[0] == 400
            client.activate(invitation, "invitation primary secure password", body["display_name"])
            for kind in ("revoke", "payload-expiry", "cache-expiry"):
                pending = self.track(client.invite(self.email(kind), kind))
                pending_code = client.code(pending)
                digest = pending["challenge_id"]
                if kind == "revoke":
                    for _ in range(2):
                        assert client.request("/api/v1/principal-invitations/" + digest, None, method="DELETE", admin=True)[0] == 204
                elif kind == "payload-expiry":
                    value = json.loads(self.redis("GET", self.activation_key(digest)))
                    value["expires_at"] = int(time.time()) - 1
                    assert self.redis("SET", self.activation_key(digest), json.dumps(value), "KEEPTTL") == "OK"
                else:
                    assert self.redis("PEXPIRE", self.activation_key(digest), "1") == "1"
                    time.sleep(0.02)
                assert client.request("/auth/password/activation/info", {"code": pending_code})[0] == 400
            self.details.append("Invitation issuance is protected by the existing administration API; codes are hashed in Redis, expire after one hour, survive harmless reads, and fail after revocation, payload expiry or store expiry.")

    def owners(self):
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            client = AccountEnrollment(self, port)
            invitation = self.track(client.invite(self.email("disabled"), "Disabled owner"))
            principal = invitation["principal"]["id"]
            status, _, _ = client.request("/api/v1/principals/" + principal, {"status": "DISABLED"}, admin=True, method="PATCH")
            assert status == 200
            assert client.request("/auth/password/activation/challenge", {"code": client.code(invitation), "password": "disabled primary password", "displayName": "Disabled owner"})[0] == 401
            assert client.request("/api/v1/principal-invitations", {"email": self.email("re-enable"), "principal_id": principal}, admin=True)[0] in (403, 409)
            assert self.postgres_scalar(f"SELECT status FROM iam_principal WHERE id='{principal}';") == "DISABLED"
            workload = next(iter(self.infrastructure.workload_credentials().values()))["principalId"]
            assert client.request("/api/v1/principal-invitations", {"email": self.email("workload"), "principal_id": workload}, admin=True)[0] in (400, 409)
            existing = client.invite(self.public_email, "Do not reset", self.public_principal)
            challenge = client.challenge(client.code(existing), "must not replace original password", "Do not reset")
            assert challenge["existingTotp"] and "secret" not in challenge and "uri" not in challenge
            before = self.postgres_scalar(f"SELECT secret_data FROM iam_credential WHERE kind='password' AND principal_id='{self.public_principal}';")
            _, proof = AuthenticatorAppTotpOracle.next_code(self.public_secret, self.public_counter)
            assert client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": proof})[0] == 409
            assert self.postgres_scalar(f"SELECT secret_data FROM iam_credential WHERE kind='password' AND principal_id='{self.public_principal}';") == before
            self.details.append("Expired or disabled recipients cannot acquire credentials; invitations never re-enable users, target WORKLOAD Principals, reset a password or replace an existing TOTP factor.")

    def modes(self):
        for public, invitation_enabled in ((False, True), (True, False), (False, False)):
            label = f"{int(public)}-{int(invitation_enabled)}"
            with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                client = AccountEnrollment(self, port)
                invitation = self.track(client.invite(self.email("mode-" + label), "Mode boundary"))
            with self.registration_policy({"public": {"enabled": public}, "invitation": {"enabled": invitation_enabled}}):
                with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                    client = AccountEnrollment(self, port)
                    status, body = self._http(port, E2EOtherDefinitions.AUTHN_HOST, "/.well-known/authn.json")
                    assert status == 200
                    capabilities = json.loads(body)["standalone"]["password"]["registration"]
                    assert capabilities["public"]["enabled"] is public
                    assert capabilities["invitation"]["enabled"] is invitation_enabled
                    if not public:
                        assert client.request("/auth/password/register", {"email": self.email("off")})[0] == 404
                    else:
                        email = self.email("public-only-" + label)
                        assert client.request("/auth/password/register", {"email": email, "turnstileToken": "mode-proof-" + uuid.uuid4().hex})[0] == 202
                        code = client.email_code(email)
                        challenge = client.challenge(code, "public-only activation password", "Public-only user")
                        status, activated, _ = client.request("/auth/password/activation/verify", {"challengeId": challenge["challengeId"], "totp": AuthenticatorAppTotpOracle.code(challenge["secret"])})
                        assert status == 200, (status, activated)
                        self.created.add(activated["principal"]["principalId"])
                    if invitation_enabled:
                        client.activate(invitation, "invitation-only still functional", "Mode boundary")
                    else:
                        assert client.request("/api/v1/principal-invitations", {"email": self.email("off"), "display_name": "Off"}, admin=True)[0] == 404
                        assert client.request("/auth/password/activation/info", {"code": client.code(invitation)})[0] == 404

    @contextmanager
    def registration_policy(self, updates):
        infrastructure = self.infrastructure
        strategies = {}
        if self.context.deployer == "docker":
            path = infrastructure.runtime_dir / "authguard.yaml"
            original = path.read_text()
        else:
            resource = infrastructure.kubectl("get", "configmap", self.authguard_release + "-config", "-n", self.namespace, "-o", "json").output
            original = json.loads(resource)["data"]["authguard.yaml"]
            for deployment in (self.authguard_authn_service, self.authguard_authz_service):
                resource = infrastructure.kubectl("get", "deployment", deployment, "-n", self.namespace, "-o", "json").output
                strategies[deployment] = json.loads(resource)["spec"]["strategy"]
        config = yaml.safe_load(original)
        E2EOtherDefinitions.merge(config["authn"]["standalone"]["password"]["registration"], updates)

        def install(text):
            if self.context.deployer == "docker":
                path.write_text(text)
                infrastructure._compose("restart", "authn", "authz")
                for service in ("authn", "authz"):
                    infrastructure._wait_for_http(service, infrastructure.management_port, "/readyz")
            else:
                patch = json.dumps({"data": {"authguard.yaml": text}})
                infrastructure.kubectl("patch", "configmap", self.authguard_release + "-config", "-n", self.namespace, "--type=merge", "-p", patch)
                for deployment in (self.authguard_authn_service, self.authguard_authz_service):
                    pods = infrastructure._deployment_pods(deployment)
                    infrastructure.kubectl("rollout", "restart", "deployment/" + deployment, "-n", self.namespace)
                    # These are restart fault fixtures, not graceful-drain tests.
                    if pods:
                        infrastructure.kubectl("delete", "pod", *pods, "-n", self.namespace, "--grace-period=1", "--wait=true")
                    infrastructure.wait_for_deployment(deployment)
            # Readiness of a process precedes data-plane health/outlier recovery.
            with self._forward_service(self._envoy_proxy_service(), 8082) as port:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    try:
                        status, _ = self._http(port, E2EOtherDefinitions.AUTHN_HOST, "/.well-known/authn.json")
                        if status == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.2)
                else:
                    raise RuntimeError("Gateway did not recover its AuthN metadata route")
        try:
            # Single-replica fault fixtures must not need a second Pod's memory.
            for deployment in strategies:
                patch = json.dumps({"spec": {"strategy": {"type": "Recreate", "rollingUpdate": None}}})
                infrastructure.kubectl("patch", "deployment", deployment, "-n", self.namespace, "--type=merge", "-p", patch)
            install(yaml.safe_dump(config, sort_keys=False))
            yield
        finally:
            try:
                install(original)
            finally:
                for deployment, strategy in strategies.items():
                    patch = json.dumps({"spec": {"strategy": strategy}})
                    infrastructure.kubectl("patch", "deployment", deployment, "-n", self.namespace, "--type=merge", "-p", patch)

    def registration_requests_from_service(self, service, email, count=1):
        program = r"""
import http.client, ipaddress, json, os, socket, ssl, sys
from pathlib import Path
host, port, authority, email, count = sys.argv[1:]
responses = []
local, domain = email.rsplit("@", 1)
context = ssl.create_default_context(cafile=str(Path(os.environ["TLS_CERTIFICATE_FILE"]).with_name("ca.crt")))
for attempt in range(int(count)):
    with socket.create_connection((host, int(port)), timeout=15) as raw:
        address = ipaddress.ip_address(raw.getsockname()[0])
        client = str(getattr(address, 'ipv4_mapped', None) or address)
        secure = context.wrap_socket(raw, server_hostname=authority)
        connection = http.client.HTTPConnection(host, int(port), timeout=15)
        connection.sock = secure
        connection.request('POST', '/auth/password/register', json.dumps({'email': email if int(count) == 1 else f'{local}+{attempt}@{domain}'}), headers={
            'Host': authority, 'Content-Type': 'application/json',
            'X-Forwarded-For': '203.0.113.99' if int(count) == 1 else f'198.51.100.{attempt + 1}',
            'X-Envoy-External-Address': '203.0.113.77',
        })
        response = connection.getresponse()
        body = json.loads(response.read())
        responses.append({'client_ip': client, 'status': response.status, 'code': body.get('code'), 'retry_after': response.getheader('Retry-After')})
        connection.close()
print(json.dumps(responses))
"""
        gateway = self.internal_hostname(self._envoy_proxy_service())
        command = ("python", "-c", program, gateway, "8082", E2EOtherDefinitions.AUTHN_HOST, email, str(count))
        if self.context.deployer == "docker":
            result = self.infrastructure._compose("exec", "-T", service, *command)
        else:
            result = self.infrastructure.exec("deployment/" + service, *command)
        return json.loads(result.output)

    def forwarded_clients(self):
        peers = []
        for index, service in enumerate((self.mock_idp_service, "notification")):
            payload = self.registration_requests_from_service(service, self.email(f"peer-{index}"))[0]
            assert payload["status"] == 403 and payload["code"] == "captcha_failed", payload
            address = payload["client_ip"]
            peers.append(address)
            key = "authguard:registration:email:ip:v1:" + hashlib.sha256(address.encode()).hexdigest()
            assert self.redis("GET", key) == "1", "IP counter must identify the original client, not the forwarding Envoy"
        assert peers[0] != peers[1]
        self.registration_peer_ip = peers[0]
        for forged in ("203.0.113.99", "203.0.113.77"):
            key = "authguard:registration:email:ip:v1:" + hashlib.sha256(forged.encode()).hexdigest()
            assert not self.redis("GET", key), "forged forwarding headers allocated a counter"
        self.details.append("Two real client containers/Pods retain distinct IP counters through the same TLS Gateway; client-supplied forwarding prefixes and x-envoy-external-address cannot select their identities.")

    def limits(self):
        policy = self.context.state["authguard_config"]["authn"]["standalone"]["password"]["registration"]["rate_limit"]
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            client = AccountEnrollment(self, port)
            email = self.email("rate-email")
            for attempt in range(policy["email_attempts"] + 1):
                status, result, headers = client.request("/auth/password/register", {"email": "  " + email.upper() + "  "}, headers={"X-Forwarded-For": f"192.0.2.{attempt + 1}", "X-Envoy-External-Address": f"192.0.2.{attempt + 1}"})
                assert status == (403 if attempt < policy["email_attempts"] else 429)
            assert result["code"] == "registration_locked" and 259190 <= int(headers["Retry-After"]) <= 259200
            email_key = "authguard:registration:email:email:v1:" + hashlib.sha256(email.encode()).hexdigest() + ":lock"
            assert 259180 <= int(self.redis("TTL", email_key)) <= 259200
            first_ttl = int(self.redis("TTL", email_key))
            assert client.request("/auth/password/register", {"email": email})[0] == 429
            assert int(self.redis("TTL", email_key)) <= first_ttl
        # Exercise the real data plane; an API-server port forward is not a client IP.
        ip_key = "authguard:registration:email:ip:v1:" + hashlib.sha256(self.registration_peer_ip.encode()).hexdigest()
        initial = int(self.redis("GET", ip_key))
        assert initial == 1, initial
        responses = self.registration_requests_from_service(
            self.mock_idp_service, self.email("rate-ip"), policy["ip_attempts"] + 1,
        )
        allowed = policy["ip_attempts"] - initial
        assert [item["status"] for item in responses] == [403] * allowed + [429] * (len(responses) - allowed), responses
        assert all(item["client_ip"] == self.registration_peer_ip for item in responses)
        assert responses[-1]["code"] == "registration_locked" and int(responses[-1]["retry_after"]) >= 259180, responses[-1]
        assert int(self.redis("GET", ip_key)) == policy["ip_attempts"] + 1
        assert 259180 <= int(self.redis("TTL", ip_key + ":lock")) <= 259200
        assert not self.redis("GET", "authguard:registration:email:ip:v1:" + hashlib.sha256(b"198.51.100.1").hexdigest())
        self.details.append("Normalized-email and real source-IP locks are independent, stored for the default 72 hours and never extended by blocked attempts; changing untrusted forwarding headers cannot evade the IP cap.")

    def activation_key(self, digest):
        authority = hashlib.sha256(self.authn_issuer.encode()).hexdigest()
        return "authguard:activation:v1:" + authority + ":" + digest

    def redis(self, *arguments):
        prefix = self.context.state["authguard_config"]["cache"]["redis"]["key_prefix"].rstrip(":")
        arguments = (arguments[0], prefix + ":" + arguments[1], *arguments[2:])
        command = ("bash", "-ec", 'REDISCLI_AUTH="$REDIS_PASSWORD" exec /opt/bitnami/redis/bin/redis-cli -c --no-auth-warning --raw --tls --cacert "$REDIS_TLS_CA_FILE" --sni "$1" -h "$1" -p 6379 "${@:2}"', "registration-cache", self.redis_service, *arguments)
        if self.context.deployer == "docker":
            return self.infrastructure._compose("exec", "-T", self.redis_service, *command).output.strip()
        pod = self.infrastructure.kubectl("get", "pods", "-n", self.namespace, "-l", f"app.kubernetes.io/instance={self.authguard_release},app.kubernetes.io/name=redis-cluster", "-o", "jsonpath={.items[0].metadata.name}").output.strip()
        return self.infrastructure.kubectl("exec", "-n", self.namespace, pod, "--", *command).output.strip()
