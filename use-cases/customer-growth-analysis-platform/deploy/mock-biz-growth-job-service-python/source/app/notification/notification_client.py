from __future__ import annotations

import json
import os
import ssl
from urllib import request
from sdk.authn import AuthguardAuthnClient


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NotificationClient:
    def __init__(self):
        self.authn_client = AuthguardAuthnClient.from_env().for_workload_identity()
        self.endpoint = os.environ["NOTIFICATION_URL"]
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=os.environ["AUTHGUARD__SDK__AUTHN__TLS_CA_FILE"])
        self.opener = request.build_opener(
            NoRedirect(), request.HTTPSHandler(context=context)
        )

    def send(self, result: dict) -> dict:
        token = self.authn_client.get_access_token()
        outgoing = request.Request(
            self.endpoint,
            data=json.dumps(result).encode(),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with self.opener.open(outgoing, timeout=10) as response:
            if response.status != 201:
                raise RuntimeError("notification rejected")
            return json.loads(response.read(65536))
