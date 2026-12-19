"""API-only notification receiver: Envoy/PDP authorization, no SQL data scope."""
from __future__ import annotations

import json
import ssl
import os
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sdk.authz import AuthguardAuthzClient

ACTION = "customer-growth.notification.send"
RESOURCE = "urn:iam:global:notification:global:workload-sa-contract:notifications/customer-growth"


class NotificationServer(ThreadingHTTPServer):
    def __init__(self, address):
        super().__init__(address, NotificationHandler)
        self.access_filter = AuthguardAuthzClient.from_env().for_application("notification-service").for_access_filter()
        self.lock = threading.Lock()
        self.arrivals = 0
        self.deliveries = []


class NotificationHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def header(self, name):
        return self.headers.get(name)

    def reply(self, status, body):
        encoded = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, {"status": "ok"})
        if self.path == "/internal/deliveries":
            with self.server.lock:
                return self.reply(
                    200,
                    {
                        "arrivals": self.server.arrivals,
                        "deliveries": self.server.deliveries[:],
                    },
                )
        self.reply(404, {"code": "not_found"})

    def do_POST(self):
        if self.path != "/notifications/customer-growth":
            return self.reply(404, {"code": "not_found"})
        with self.server.lock:
            self.server.arrivals += 1
        try:
            with self.server.access_filter.enter(self) as access_scope:
                context = access_scope.request_access
                if (
                    context is None
                    or context.action != ACTION
                    or context.resource_urn != RESOURCE
                ):
                    return self.reply(403, {"code": "invalid_api_authorization"})
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    return self.reply(400, {"code": "invalid_notification"})
                body = json.loads(self.rfile.read(length))
                if not isinstance(body.get("jobRunId"), str) or not isinstance(
                    body.get("growthRate"), (int, float)
                ):
                    return self.reply(400, {"code": "invalid_notification"})
        except (ValueError, TypeError, PermissionError):
            return self.reply(403, {"code": "invalid_api_authorization"})
        delivery = {
            **body,
            "deliveryId": body["jobRunId"],
            "principalId": context.principal_id,
            "action": context.action,
        }
        with self.server.lock:
            self.server.deliveries.append(delivery)
        logging.info(
            json.dumps(
                {
                    "event": "customer_growth.notification.delivered",
                    "principal_id": context.principal_id,
                    "job_run_id": body["jobRunId"],
                }
            )
        )
        self.reply(201, delivery)


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    server = NotificationServer(("0.0.0.0", 8080))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        os.environ["TLS_CERTIFICATE_FILE"], os.environ["TLS_PRIVATE_KEY_FILE"]
    )
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
