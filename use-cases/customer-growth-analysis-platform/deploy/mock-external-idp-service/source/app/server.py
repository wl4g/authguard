"""E2E contracts for GitHub, Google, WeChat, and QQ OAuth-like APIs.

This service deliberately does not implement OpenID Connect discovery, JWKS,
or ID tokens. The E2E suite verifies standards-based OIDC against its real
Keycloak deployment.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, jsonify, redirect, request
from app.directory import DirectoryError, DirectoryRepository

CLIENTS = {
    "e2e-authguard-github-client": {
        "provider": "github",
        "secret": os.environ.get("MOCK_IDP_GITHUB_CLIENT_SECRET", ""),
        "identity": {
            "id": 987654,
            "login": "github-reader",
            "email": "github-reader@example.net",
        },
    },
    "e2e-authguard-google-client": {
        "provider": "google",
        "secret": os.environ.get("MOCK_IDP_GOOGLE_CLIENT_SECRET", ""),
        "identity": {
            "sub": "google-editor-001",
            "name": "google-editor",
            "email": "google-editor@example.net",
        },
    },
    "e2e-authguard-wechat-app": {
        "provider": "wechat",
        "secret": os.environ.get("MOCK_IDP_WECHAT_CLIENT_SECRET", ""),
        "identity": {
            "unionid": "wechat-union-001",
            "openid": "wechat-open-001",
        },
    },
    "e2e-authguard-wecom-corp": {
        "provider": "wecom",
        "secret": os.environ.get("MOCK_IDP_WECOM_CLIENT_SECRET", ""),
        "identity": {"userid": "wecom-employee-001"},
    },
    "e2e-authguard-qq-app": {
        "provider": "qq",
        "secret": os.environ.get("MOCK_IDP_QQ_CLIENT_SECRET", ""),
        "identity": {"openid": "qq-open-001"},
    },
}
CLIENTS["e2e-authguard-entraid-client"] = {
    "provider": "entraid",
    "secret": os.environ.get("MOCK_IDP_ENTRAID_CLIENT_SECRET", ""),
    "identity": {"id": "714e5c0d-4839-431b-ac3a-6494a23200df", "displayName": "Corporate Entra Analyst", "userPrincipalName": "entra-analyst@example-corp.example", "mail": "entra-analyst@example-corp.example"},
}
AUTHORIZATION_CODES: dict[str, dict[str, str]] = {}
ACCESS_TOKENS: dict[str, str] = {}
EXPECTED_SCOPES = {
    "github": "read:user user:email",
    "google": "profile email",
    "wechat": "snsapi_login",
    "qq": "get_user_info,get_vip_info",
    "wecom": "snsapi_base",
    "entraid": "https://graph.microsoft.com/User.Read",
}

FAULTS: dict[str, str] = {}
CALLS: list[dict[str, object]] = []
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16384


@app.before_request
def directory_authentication():
    if not request.path.startswith("/directory/v1/"):
        return None
    # Consume the bounded body before an early denial can close its TLS socket.
    request.get_data()
    expected = os.getenv("MOCK_IDP_DIRECTORY_ADMIN_KEY" if request.method not in {"GET", "HEAD"} else "MOCK_IDP_DIRECTORY_API_KEY", "")
    supplied = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if not expected or not supplied:
        return jsonify(error="invalid_directory_credentials"), 401
    if not hmac.compare_digest(expected, supplied):
        return jsonify(error="directory_access_denied"), 403
    if "directory" not in app.extensions:
        app.extensions["directory"] = DirectoryRepository()
    return None


@app.errorhandler(DirectoryError)
def directory_error(failure):
    return jsonify(error=failure.code), failure.status


@app.get("/directory/v1/<kind>/search")
def directory_search(kind):
    repository = app.extensions["directory"]
    if request.args.get("id"):
        return jsonify(repository.get(kind, request.args["id"]))
    try:
        offset, limit = int(request.args.get("offset", "0")), int(request.args.get("limit", "20"))
    except ValueError:
        raise DirectoryError(400, "invalid_search") from None
    return jsonify(data={"items": repository.search(kind, request.args.get("search", ""), offset, limit)})


@app.post("/directory/v1/<kind>")
def directory_create(kind):
    resource = app.extensions["directory"].create(kind, request.get_json())
    return jsonify(resource), 201, {"ETag": '"' + str(resource["revision"]) + '"'}


@app.route("/directory/v1/<kind>/<identifier>", methods=["GET", "PATCH", "DELETE"])
def directory_resource(kind, identifier):
    repository = app.extensions["directory"]
    if request.method == "GET":
        resource = repository.get(kind, identifier)
    else:
        expected = request.headers.get("If-Match")
        if expected is None:
            raise DirectoryError(428, "revision_required")
        try:
            revision = int(expected.strip('"'))
        except ValueError:
            raise DirectoryError(400, "invalid_revision") from None
        if request.method == "DELETE":
            repository.delete(kind, identifier, revision)
            return "", 204
        resource = repository.update(kind, identifier, request.get_json(), revision)
    return jsonify(resource), 200, {"ETag": '"' + str(resource["revision"]) + '"'}



@app.before_request
def record_protocol_call():
    provider = request.path.split("/")[1]
    if provider in EXPECTED_SCOPES:
        CALLS.append(
            {
                "provider": provider,
                "path": request.path,
                "method": request.method,
                "queryKeys": sorted(request.args),
                "formKeys": sorted(request.form),
                "bearer": request.headers.get("Authorization", "").startswith(
                    "Bearer "
                ),
            }
        )
        mode = FAULTS.get(provider)
        if mode == "http_error" and request.path not in {
            "/" + provider + "/connect/qrconnect",
            "/" + provider + "/login/oauth/authorize",
            "/" + provider + "/o/oauth2/v2/auth",
            "/" + provider + "/oauth2.0/authorize",
            "/wecom/connect/oauth2/authorize",
            "/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize",
        }:
            return jsonify(error="temporarily_unavailable"), 503
        if mode == "invalid_json" and request.path not in {
            "/github/login/oauth/authorize",
            "/google/o/oauth2/v2/auth",
            "/wechat/connect/qrconnect",
            "/qq/oauth2.0/authorize",
            "/wecom/connect/oauth2/authorize",
            "/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize",
        }:
            return Response("invalid provider JSON", mimetype="application/json")


@app.get("/__e2e/<provider>/calls")
def protocol_calls(provider: str):
    return jsonify([call for call in CALLS if call["provider"] == provider])


@app.post("/__e2e/<provider>/fault")
def protocol_fault(provider: str):
    mode = (request.get_json(silent=True) or {}).get("mode", "none")
    if provider not in EXPECTED_SCOPES or mode not in {
        "none",
        "http_error",
        "invalid_json",
        "api_error",
        "missing_subject",
    }:
        return jsonify(error="invalid_request"), 400
    FAULTS[provider] = mode
    return jsonify(provider=provider, mode=mode)


@app.get("/wecom/connect/oauth2/authorize")
def wecom_authorize():
    if request.args.get("agentid") != "100001":
        return jsonify(errcode=40013), 400
    return _authorize("wecom", "appid")


# WeCom: application access token; the browser code is consumed by getuserinfo.
# https://developer.work.weixin.qq.com/document/path/91039
@app.get("/wecom/cgi-bin/gettoken")
def wecom_token():
    client_id = request.args.get("corpid", "")
    client = CLIENTS.get(client_id)
    if (
        client is None
        or client["provider"] != "wecom"
        or not secrets.compare_digest(
            client["secret"], request.args.get("corpsecret", "")
        )
    ):
        return jsonify(errcode=40013, errmsg="invalid application credentials")
    if FAULTS.get("wecom") == "api_error":
        return jsonify(errcode=40013, access_token="must-not-use")
    token = secrets.token_urlsafe(32)
    ACCESS_TOKENS[token] = client_id
    return jsonify(errcode=0, errmsg="ok", access_token=token, expires_in=7200)


# https://developer.work.weixin.qq.com/document/path/98176
@app.get("/wecom/cgi-bin/auth/getuserinfo")
def wecom_userinfo():
    client_id = ACCESS_TOKENS.get(request.args.get("access_token", ""))
    client = CLIENTS.get(client_id or "")
    code = request.args.get("code", "")
    flow = AUTHORIZATION_CODES.get(code)
    if (
        client is None
        or client["provider"] != "wecom"
        or flow is None
        or flow["provider"] != "wecom"
        or flow["client_id"] != client_id
        or not _valid_pkce(flow["code_challenge"], request.args.get("code_verifier", ""))
    ):
        return jsonify(errcode=40029, errmsg="invalid or replayed code")
    AUTHORIZATION_CODES.pop(code)
    if FAULTS.get("wecom") == "missing_subject":
        return jsonify(errcode=0, errmsg="ok")
    return jsonify(errcode=0, errmsg="ok", **client["identity"])


@app.get("/healthz")
def healthz():
    """Local Kubernetes probe; this is not an external IdP contract."""
    ready = all(client["secret"] for client in CLIENTS.values())
    status = 200 if ready else 503
    return (
        jsonify(status="ok" if ready else "degraded", providers=sorted(_providers())),
        status,
    )


SMS_CODES: dict[str, str] = {}


@app.post("/sms/send")
def sms_send():
    """Bounded Authguard SMS webhook fixture used only for mobile OTP linking."""
    payload = request.get_json(silent=True) or {}
    phone, code = str(payload.get("to", "")), str(payload.get("code", ""))
    if not phone or not code:
        return jsonify(error="invalid_sms"), 400
    SMS_CODES[phone] = code
    return jsonify(ok=True)


@app.get("/sms/code")
def sms_code():
    """Test-only retrieval of the last delivered code; consumers never call this."""
    code = SMS_CODES.pop(request.args.get("phone", ""), None)
    if code is None:
        return jsonify(error="missing_sms"), 404
    return jsonify(code=code)


@app.post("/fault/ethereum/<chain_id>/timeout")
def ethereum_rpc_timeout(chain_id: str):
    """RPC fault injection only; successful wallet cases use the real local Anvil."""
    time.sleep(3)
    payload = request.get_json(silent=True) or {}
    return jsonify(
        jsonrpc="2.0",
        id=payload.get("id"),
        error={"code": -32000, "message": f"simulated chain {chain_id} timeout"},
    )


# GitHub OAuth web flow:
# https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#1-request-a-users-github-identity
@app.get("/github/login/oauth/authorize")
def github_authorize():
    return _authorize("github", "client_id")


# Google OAuth 2.0 web-server flow:
# https://developers.google.com/identity/protocols/oauth2/web-server#httprest_1
@app.get("/google/o/oauth2/v2/auth")
def google_authorize():
    return _authorize("google", "client_id")


# WeChat website login authorization:
# https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html
@app.get("/wechat/connect/qrconnect")
def wechat_authorize():
    return _authorize("wechat", "appid")


# QQ server-side authorization-code flow, step 1:
# https://wiki.connect.qq.com/使用authorization_code获取access_token
@app.get("/qq/oauth2.0/authorize")
def qq_authorize():
    return _authorize("qq", "client_id")


# Local Microsoft v2 wire contract; this does not claim live Microsoft cloud validation.
@app.get("/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize")
def entraid_authorize():
    if request.args.get("code_challenge_method") != "S256" or not request.args.get("code_challenge"):
        return jsonify(error="invalid_request"), 400
    return _authorize("entraid", "client_id")


@app.post("/entraid/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token")
def entraid_token():
    client_id, client_secret = _client_credentials()
    response = _exchange_token("entraid", request.form.get("code", ""), client_id,
                               client_secret, request.form.get("redirect_uri", ""),
                               request.form.get("grant_type", ""), request.form.get("code_verifier", ""))
    return response if isinstance(response, tuple) else jsonify(**response, expires_in=3600, token_type="Bearer")


@app.get("/entraid/graph/v1.0/me")
def entraid_profile():
    return _bearer_identity("entraid")


# GitHub authorization-code token exchange:
# https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#2-users-are-redirected-back-to-your-site-by-github
@app.post("/github/login/oauth/access_token")
def github_token():
    client_id, client_secret = _client_credentials()
    response = _exchange_token(
        "github",
        request.form.get("code", ""),
        client_id,
        client_secret,
        request.form.get("redirect_uri", ""),
        request.form.get("grant_type", ""),
        request.form.get("code_verifier", ""),
    )
    if isinstance(response, tuple):
        return response
    if "application/json" in request.headers.get("Accept", ""):
        return jsonify(**response, scope="read:user,user:email", token_type="bearer")
    response.update(scope="read:user,user:email", token_type="bearer")
    return _form_response(response)


# Google OAuth 2.0 authorization-code token exchange:
# https://developers.google.com/identity/protocols/oauth2/web-server#exchange-authorization-code
@app.post("/google/token")
def google_token():
    client_id, client_secret = _client_credentials()
    response = _exchange_token(
        "google",
        request.form.get("code", ""),
        client_id,
        client_secret,
        request.form.get("redirect_uri", ""),
        request.form.get("grant_type", ""),
        request.form.get("code_verifier", ""),
    )
    if isinstance(response, tuple):
        return response
    return jsonify(
        **response, expires_in=3600, scope="profile email", token_type="Bearer"
    )


# WeChat exchanges code, appid, and secret in the query string with GET:
# https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html
@app.get("/wechat/sns/oauth2/access_token")
def wechat_token():
    response = _exchange_token(
        "wechat",
        request.args.get("code", ""),
        request.args.get("appid", ""),
        request.args.get("secret", ""),
        None,
        request.args.get("grant_type", ""),
        request.args.get("code_verifier", ""),
    )
    if isinstance(response, tuple):
        return response
    if FAULTS.get("wechat") == "missing_subject":
        return jsonify(**response, expires_in=7200)
    identity = CLIENTS["e2e-authguard-wechat-app"]["identity"]
    return jsonify(
        **response,
        expires_in=7200,
        refresh_token=secrets.token_urlsafe(32),
        openid=identity["openid"],
        scope="snsapi_login",
        unionid=identity["unionid"],
    )


# QQ uses GET and query credentials; fmt=json selects its documented JSON form:
# https://wiki.connect.qq.com/使用authorization_code获取access_token
@app.get("/qq/oauth2.0/token")
def qq_token():
    response = _exchange_token(
        "qq",
        request.args.get("code", ""),
        request.args.get("client_id", ""),
        request.args.get("client_secret", ""),
        request.args.get("redirect_uri", ""),
        request.args.get("grant_type", ""),
        request.args.get("code_verifier", ""),
    )
    if isinstance(response, tuple):
        return response
    response.update(expires_in=5_184_000, refresh_token=secrets.token_urlsafe(32))
    return (
        jsonify(response)
        if request.args.get("fmt") == "json"
        else _form_response(response)
    )


# GitHub REST API for the authenticated OAuth user:
# https://docs.github.com/en/rest/users/users#get-the-authenticated-user
@app.get("/github/user")
def github_user():
    return _bearer_identity("github")


# Google UserInfo called with an OAuth bearer access token (no ID token here):
# https://developers.google.com/identity/openid-connect/openid-connect#obtainuserinfo
@app.get("/google/oauth2/v3/userinfo")
def google_userinfo():
    return _bearer_identity("google")


# QQ obtains the stable OpenID after token exchange; fmt=json avoids JSONP:
# https://wiki.connect.qq.com/获取用户openid_oauth2-0
@app.get("/qq/oauth2.0/me")
def qq_openid():
    token = request.args.get("access_token", "")
    client_id = ACCESS_TOKENS.get(token)
    client = CLIENTS.get(client_id or "")
    if client is None or client["provider"] != "qq":
        return jsonify(error=100015, error_description="invalid access token"), 401
    payload = {"client_id": client_id}
    if FAULTS.get("qq") != "missing_subject":
        payload["openid"] = client["identity"]["openid"]
    if request.args.get("fmt") == "json":
        return jsonify(payload)
    return Response(
        f"callback( {json.dumps(payload)} );", mimetype="application/javascript"
    )


def _authorize(provider: str, client_parameter: str):
    client_id = request.args.get(client_parameter, "")
    redirect_uri = request.args.get("redirect_uri", "")
    state = request.args.get("state", "")
    client = CLIENTS.get(client_id)
    redirect_target = urlsplit(redirect_uri)
    if (
        request.args.get("response_type") != "code"
        or client is None
        or client["provider"] != provider
        or redirect_target.scheme != "https"
        or redirect_target.hostname
        not in {"e2e-authguard-authn.customer-growth.local", "localhost"}
        or redirect_target.port != 8082
        or redirect_target.path != f"/auth/federation/oauth2/{provider}/callback"
        or not state
        or request.args.get("scope") != EXPECTED_SCOPES[provider]
    ):
        return jsonify(error="invalid_request"), 400
    code = secrets.token_urlsafe(24)
    AUTHORIZATION_CODES[code] = {
        "provider": provider,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": request.args.get("code_challenge", ""),
    }
    separator = "&" if "?" in redirect_uri else "?"
    return redirect(
        f"{redirect_uri}{separator}{urlencode({'code': code, 'state': state})}", 302
    )


def _exchange_token(
    provider: str,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str | None,
    grant_type: str,
    code_verifier: str,
):
    flow = AUTHORIZATION_CODES.get(code)
    client = CLIENTS.get(client_id)
    if (
        grant_type != "authorization_code"
        or flow is None
        or flow["provider"] != provider
        or flow["client_id"] != client_id
        or (redirect_uri is not None and flow["redirect_uri"] != redirect_uri)
        or not _valid_pkce(flow["code_challenge"], code_verifier)
        or client is None
        or not secrets.compare_digest(client["secret"], client_secret)
    ):
        return jsonify(error="invalid_grant"), 400
    AUTHORIZATION_CODES.pop(code)
    access_token = secrets.token_urlsafe(32)
    ACCESS_TOKENS[access_token] = client_id
    return {"access_token": access_token}


def _client_credentials() -> tuple[str, str]:
    return request.form.get("client_id", ""), request.form.get("client_secret", "")


def _bearer_identity(provider: str):
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    client_id = ACCESS_TOKENS.get(token)
    client = CLIENTS.get(client_id or "")
    if client is None or client["provider"] != provider:
        return jsonify(error="invalid_token"), 401
    if FAULTS.get(provider) == "missing_subject":
        return jsonify({})
    return jsonify(client["identity"])


def _valid_pkce(challenge: str, verifier: str) -> bool:
    if not challenge:
        return True
    digest = hashlib.sha256(verifier.encode()).digest()
    actual = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return secrets.compare_digest(challenge, actual)


def _form_response(payload: dict[str, object]) -> Response:
    return Response(urlencode(payload), mimetype="application/x-www-form-urlencoded")


def _providers() -> set[str]:
    return {client["provider"] for client in CLIENTS.values()}
