"""Scrape a live customer-growth deployment and verify both Grafana planes."""

from __future__ import annotations

from collections import defaultdict
import json
from math import isfinite
import re
import time
from urllib import parse

from playwright.sync_api import Error, expect, sync_playwright

from util.constant import E2EOtherDefinitions
from verifier.authn.authn_protocol import AuthnProtocolVerifier


class E2ES53GrafanaVerifier(AuthnProtocolVerifier):
    scenario_id = "53"
    title = "Observability: Grafana infrastructure and application dashboards"
    chart_dir = E2EOtherDefinitions.DEPLOY_DIR
    dashboards_dir = chart_dir / "grafana/helm/dashboards"
    prometheus = "prometheus"
    grafana = "grafana"
    check_route = 'route="envoy.service.auth.v3.Authorization/Check",method="gRPC"'

    def deploy(self, context):
        runtime = self.infrastructure
        namespace = runtime.namespace
        self.redis_nodes = int(runtime.kubectl(
            "get", "statefulset", self.redis_service, "-n", namespace,
            "-o", "jsonpath={.spec.replicas}",
        ).output.strip())
        redis_targets = [
            f"rediss://{self.redis_service}-{index}.{self.redis_service}-headless.{namespace}.svc.cluster.local:6379"
            for index in range(self.redis_nodes)
        ]
        images = runtime.image_references
        for key in ("prometheus", "grafana", "redis_exporter", "postgres_exporter", "python_runtime"):
            runtime._ensure_local_image(images[key])
            runtime._import_image(images[key])
        runtime.helm_install(
            self.prometheus, self.chart_dir / "prometheus/helm",
            {
                "image": images["prometheus"], "authnService": self.authguard_authn_service,
                "authzService": self.authguard_authz_service, "managementPort": self.management_port,
                "caSecretName": self.authguard_authn_service + "-tls",
                "redis": {"image": images["redis_exporter"], "passwordInitImage": images["python_runtime"],
                          "secretName": self.redis_service, "targets": redis_targets},
                "postgresql": {"image": images["postgres_exporter"]},
            }, "--wait", "--timeout", "240s",
        )
        runtime.helm_install(
            self.grafana, self.chart_dir / "grafana/helm", {"image": images["grafana"]},
            "--wait", "--timeout", "240s",
        )

    def verifier(self, context):
        return self.execute(self.verify_dashboard)

    def verify_dashboard(self):
        with self._forward_service(self.prometheus, 9090) as prometheus:
            self.step("Scrape kubelet, AuthGuard, Redis nodes and PostgreSQL", lambda: self.wait_for_targets(prometheus))
            start = int(time.time() * 1000) - 5_000
            self.step("Generate LDAP outcomes and Envoy allow and deny decisions", lambda: self.verify_traffic(prometheus))
            end = int(time.time() * 1000)
        with self._forward_service(self.grafana, 3000) as port:
            self.verify_ui(f"http://127.0.0.1:{port}", start, end)

    def query(self, port, query):
        status, body = self._http(
            port, self.prometheus, "/api/v1/query?" + parse.urlencode({"query": query}),
        )
        assert status == 200, (query, status, body)
        payload = json.loads(body)
        assert payload["status"] == "success", payload
        return sum(float(result["value"][1]) for result in payload["data"]["result"])

    def wait_for_targets(self, port):
        expected = {
            'sum(up{job="authguard"})': 2,
            'count(authguard_envoy_check_duration_seconds_count{component="authz"})': 1,
            'count(node_cpu_usage_seconds_total{job="kubelet-resource"})': 1,
            'count(rate(node_cpu_usage_seconds_total{job="kubelet-resource"}[2m]))': 1,
            'count(rate(pod_cpu_usage_seconds_total{job="kubelet-resource"}[2m]))': 5,
            'count(pod_memory_working_set_bytes{job="kubelet-resource"})': 5,
            'sum(redis_up{job="redis"})': self.redis_nodes,
            'sum(pg_up{job="postgres"})': 1,
            'sum(redis_commands_processed_total{job="redis"})': 1,
            'sum(pg_stat_database_xact_commit{job="postgres",datname="e2e_authguard_customer_growth"})': 1,
        }
        self.wait_for_samples(port, expected, 120)

    def wait_for_samples(self, port, expected, timeout):
        deadline = time.monotonic() + timeout
        while True:
            actual = {query: self.query(port, query) for query in expected}
            if all(actual[query] >= value for query, value in expected.items()):
                return
            if time.monotonic() >= deadline:
                targets_status, targets = self._http(port, self.prometheus, "/api/v1/targets")
                active = json.loads(targets)["data"]["activeTargets"] if targets_status == 200 else []
                diagnostics = [(target["scrapeUrl"], target["health"], target["lastError"]) for target in active]
                raise AssertionError({"minimum": expected, "samples": actual, "targets": diagnostics})
            time.sleep(2)

    def verify_traffic(self, prometheus):
        requests = 'authguard_http_requests_total'
        flow = 'authguard_authn_flows_total'
        checks = {
            f'sum({flow}{{provider="ldap",outcome="success"}})': 4,
            f'sum({flow}{{provider="ldap",outcome!="success"}})': 4,
            f'sum({requests}{{{self.check_route},status="200"}})': 8,
            f'sum({requests}{{{self.check_route},status="403"}})': 4,
            'sum(authguard_envoy_check_duration_seconds_count)': 12,
        }
        minimum = {query: self.query(prometheus, query) + count for query, count in checks.items()}
        login = {"login": self.principal_scenarios["ldap"]["identity"]["username"], "password": "ldap-retention-password"}
        with self._forward_service(self._envoy_proxy_service(), 8082) as port:
            for _ in range(4):
                status, response = self.post(port, "/auth/federation/ldap/verify", {**login, "password": "invalid"})
                assert status == 401, (status, response.get("code"))
                identity = self.canonical_login(*self.post(port, "/auth/federation/ldap/verify", login), expected_amr=["pwd"])
                headers = {"Authorization": "Bearer " + identity.access_token}
                host = E2EOtherDefinitions.WORKLOAD_HOSTS["go-sqlx"]
                for _ in range(2):
                    allowed, body = self._http(port, host, E2EOtherDefinitions.RETENTION_JOBS, headers=headers)
                    assert allowed == 200 and json.loads(body), (allowed, body)
                denied, _ = self._http(port, host, "/customer-growth/jobs/analysis/execute", method="POST", headers=headers, json_body={})
                assert denied == 403, denied
                time.sleep(5)
        self.wait_for_samples(prometheus, minimum, 30)

    def verify_ui(self, url, start, end):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--proxy-server=direct://"])
            try:
                page = browser.new_page()
                for plane, height in (("infrastructure", 1120), ("applications", 820)):
                    page.set_viewport_size({"width": 1560, "height": height})
                    self.step(f"Verify Grafana {plane} curves and capture UI evidence",
                              lambda: self.verify_plane(page, url, start, end, plane))
                for technology, label in (("redis", "Redis Cluster dashboard"), ("postgresql", "PostgreSQL dashboard")):
                    self.step(f"Follow the application dashboard link to upstream {technology}",
                              lambda: self.verify_upstream(page, url, start, end, technology, label))
            finally:
                browser.close()

    def verify_plane(self, page, url, start, end, plane):
        dashboard = json.loads((self.dashboards_dir / f"authguard-{plane}.json").read_text())
        curves = GrafanaCurves(dashboard)
        screenshot = self.evidence_path(self._active_case_id, f"Grafana {plane}", "png")
        try:
            curves.verify(page, url, start, end)
        finally:
            page.screenshot(path=screenshot, full_page=True)
            self.record_evidence(self._active_case_id, f"Grafana {plane}", "image/png", screenshot)
        evidence = curves.evidence()
        assert all(series["minimum"] >= 0 for series in evidence), evidence
        if plane == "infrastructure":
            covered = {series["labels"]["workload"] for series in evidence if series["panel"] == "Workload working set" and series["maximum"] > 0}
            expected = {self.authguard_authn_service, self.authguard_authz_service,
                        self.envoy_proxy_deployment, self.redis_service, self.postgresql_service, "go-sqlx"}
            assert expected <= covered, (expected, covered)
        else:
            for series in evidence:
                assert series["maximum"] > 0, series
                if series["panel"] in ("AuthN authentication success and failure", "AuthZ Envoy Check outcomes"):
                    assert series["maximum"] <= 1, series
            for title in ("AuthN flow latency", "AuthZ Envoy Check latency"):
                quantiles = curves.by_panel()[title]
                times = [dict(quantiles[ref][0][1]) for ref in "ABC"]
                shared = set(times[0]).intersection(*times[1:])
                assert shared and all(times[0][point] <= times[1][point] <= times[2][point] for point in shared), title
        path = self.evidence_path(self._active_case_id, f"Grafana {plane} query samples", "json")
        path.write_text(json.dumps(evidence, indent=2) + "\n")
        self.record_evidence(self._active_case_id, f"Grafana {plane} samples", "application/json", path)

    def verify_upstream(self, page, url, start, end, technology, label):
        page.goto(f"{url}/d/authguard-applications?from={start}&to={end}", wait_until="domcontentloaded")
        page.get_by_role("link", name=label, exact=True).click(timeout=20_000)
        expect(page).to_have_url(re.compile(rf"/d/{technology}-upstream(?:[/\?]|$)"))
        dashboard = json.loads((self.dashboards_dir / "upstream" / f"{technology}.json").read_text())
        panel = next(item for item in dashboard["panels"] if item.get("targets"))
        expect(page.get_by_text(panel["title"], exact=True).first).to_be_visible(timeout=20_000)


RATE_INTERVAL = r"(?:\$__rate_interval|(?:[0-9]+(?:ms|[smhdwy]))+)"


class GrafanaCurves:
    def __init__(self, dashboard):
        self.dashboard = dashboard
        self.targets = {}
        for panel in dashboard["panels"]:
            for target in panel["targets"]:
                expression = target["expr"].split("$__rate_interval")
                pattern = re.compile(RATE_INTERVAL.join(map(re.escape, expression)))
                self.targets[panel["title"], target["refId"]] = pattern
        self.samples = {}
        self.errors = []

    def capture(self, response):
        if "/api/ds/query" not in response.url or not response.ok:
            return
        try:
            results = response.json()["results"]
            for query in response.request.post_data_json["queries"]:
                for key, pattern in self.targets.items():
                    reference = query["refId"]
                    if key[1] != reference or not pattern.fullmatch(query.get("expr", "")):
                        continue
                    frames = results.get(reference, {}).get("frames", [])
                    series = [sample for frame in frames for sample in self.frame_series(frame)]
                    if series:
                        self.samples[key] = series
        except (Error, KeyError, TypeError, ValueError) as error:
            self.errors.append(str(error))

    @staticmethod
    def frame_series(frame):
        columns = list(zip(frame["schema"]["fields"], frame["data"]["values"]))
        timestamps = next((values for field, values in columns if field["type"] == "time"), [])
        for field, values in columns:
            if field["type"] != "number":
                continue
            points = [
                (time, value) for time, value in zip(timestamps, values)
                if type(value) in (int, float) and isfinite(value)
            ]
            if len(points) >= 2 and all(a[0] < b[0] for a, b in zip(points, points[1:])):
                yield field.get("labels", {}), points

    def verify(self, page, url, start, end):
        page.on("response", self.capture)
        try:
            page.goto(f"{url}/d/{self.dashboard['uid']}?from={start}&to={end}", wait_until="domcontentloaded")
            for panel in self.dashboard["panels"]:
                heading = page.get_by_text(panel["title"], exact=True).first
                heading.scroll_into_view_if_needed(timeout=25_000)
                expect(heading).to_be_visible()
            deadline = time.monotonic() + 30
            while self.targets.keys() - self.samples.keys() and time.monotonic() < deadline:
                page.wait_for_timeout(200)
            missing = sorted(self.targets.keys() - self.samples.keys())
            assert not missing, {"missing_series": missing, "response_errors": self.errors}
            page.wait_for_function(
                "count => document.querySelectorAll('.uplot canvas').length >= count",
                arg=len(self.dashboard["panels"]), timeout=20_000,
            )
        finally:
            page.remove_listener("response", self.capture)

    def by_panel(self):
        panels = defaultdict(dict)
        for (title, reference), series in self.samples.items():
            panels[title][reference] = series
        return panels

    def evidence(self):
        return [
            {
                "panel": title, "reference": reference, "labels": labels,
                "samples": len(points), "firstTimestamp": points[0][0],
                "lastTimestamp": points[-1][0], "minimum": min(value for _, value in points),
                "maximum": max(value for _, value in points),
            }
            for (title, reference), series in sorted(self.samples.items())
            for labels, points in series
        ]
