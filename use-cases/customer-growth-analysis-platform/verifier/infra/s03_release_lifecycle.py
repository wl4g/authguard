"""Exercise PR routing, release provenance, Helm promotion and GHCR API fixtures."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

import yaml

from util.constant import E2EOtherDefinitions
from verifier.context import BaseVerifier, VerificationContext, VerificationResult


class E2ES03ReleaseLifecycleVerifier(BaseVerifier):
    scenario_id = "03"
    title = (
        "Release provenance, chart promotion and dirty artifact cleanup (API fixtures)"
    )
    requires_deployer = False

    def deploy(self, context: VerificationContext) -> None:
        """Use temporary local Git/Helm data and explicit GitHub API fixtures."""

    def init(self, context: VerificationContext) -> None:
        self.root = E2EOtherDefinitions.PROJECT_ROOT
        self.ci = yaml.safe_load((self.root / ".github/workflows/ci.yml").read_text())[
            "jobs"
        ]
        self.release = yaml.safe_load(
            (self.root / ".github/workflows/release.yml").read_text()
        )["jobs"]

    def verifier(self, context: VerificationContext) -> VerificationResult:
        return self.execute(self._verify)

    def _verify(self) -> None:
        self.step(
            "CI publishes and tests both architectures; CD only promotes before cleanup",
            self._workflow,
        )
        with tempfile.TemporaryDirectory(prefix="authguard-release-") as directory:
            self.directory = Path(directory)
            self.bin = self.directory / "bin"
            self.bin.mkdir()
            self.fixture = self.directory / "api.json"
            self.calls = self.directory / "calls.jsonl"
            self.environment = {
                **os.environ,
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                "AUTHGUARD_API_FIXTURE": str(self.fixture),
                "AUTHGUARD_API_CALLS": str(self.calls),
                "GITHUB_OUTPUT": str(self.directory / "outputs"),
                "GITHUB_REPOSITORY": "wl4g/authguard",
                "GITHUB_REPOSITORY_OWNER": "wl4g",
                "PR_NUMBER": "17",
            }
            self._write_api_fixture()
            self.step(
                "Documentation, maintenance, verification and product PRs select the appropriate checks",
                self._change_plans,
            )
            self.step(
                "Only the successful latest PR head with an identical merged tree can release",
                self._provenance,
            )
            self.step(
                "Only stable tags seed patch/minor/major versions; release reruns reuse their version",
                self._versions,
            )
            self.step(
                "Promoting a real dirty Helm archive preserves every template, value and dependency",
                self._chart,
            )
            self.step(
                "Cleanup removes every PR commit and force-pushed dirty image/chart, preserving stable and other PR versions",
                self._cleanup,
            )
            self.step(
                "Cleanup is repeatable and rejects unmerged PRs, shared stable tags and API failures",
                self._cleanup_failures,
            )
            self.step(
                "A failed cleanup cannot be reported as a successful release",
                self._comments,
            )

    def _run(
        self,
        arguments: list[str],
        *,
        env: dict | None = None,
        cwd: Path | None = None,
        success: bool = True,
    ) -> str:
        completed = subprocess.run(
            arguments,
            cwd=cwd,
            env={**self.environment, **(env or {})},
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
        )
        if success != (completed.returncode == 0):
            raise AssertionError(
                f"Unexpected exit {completed.returncode}: {arguments}\n{completed.stdout}"
            )
        return completed.stdout

    def _workflow(self) -> None:
        for job in ("build-and-test", "build-arm64"):
            assert self.ci[job]["needs"] == "plan"
            assert self.ci[job]["if"] == "needs.plan.outputs.ci_mode == 'full'"
            builds = [
                step["with"]
                for step in self.ci[job]["steps"]
                if step.get("uses") == "docker/build-push-action@v6"
            ]
            assert len(builds) == 2
            assert {build["platforms"] for build in builds} == {
                "linux/amd64" if job == "build-and-test" else "linux/arm64"
            }
            assert all("push-by-digest=true" in build["outputs"] for build in builds)
        assert self.ci["publish-dirty"]["needs"] == ["build-and-test", "build-arm64"]
        maintenance = self.ci["verify-maintenance"]
        assert maintenance["needs"] == "plan"
        assert maintenance["if"] == "needs.plan.outputs.ci_mode == 'checks'"
        assert any(
            "runner.py --scenario 03" in step.get("run", "")
            for step in maintenance["steps"]
        )
        for backend in ("docker", "kubernetes"):
            assert self.ci[f"e2e-{backend}"]["needs"] == "publish-dirty"
            commands = "\n".join(
                step.get("run", "") for step in self.ci[f"e2e-{backend}"]["steps"]
            )
            assert (
                f"make e2e-{'k8s' if backend == 'kubernetes' else backend}" in commands
            )
        assert self.release["publish"]["needs"] == "prepare"
        assert (
            self.release["publish"]["if"] == "needs.prepare.outputs.release_bump != 'none'"
        )
        assert self.release["cleanup-dirty-images"]["needs"] == ["prepare", "publish"]
        assert "release_bump == 'none'" in self.release["cleanup-dirty-images"]["if"]
        assert not self.release["cleanup-dirty-images"].get("continue-on-error", False)
        for job in self.release.values():
            assert not any(
                step.get("uses", "").startswith("docker/build-push-action")
                for step in job["steps"]
            )
        source = (self.root / ".github/workflows/release.yml").read_text()
        workflow = yaml.safe_load(source)
        triggers = workflow.get("on", workflow.get(True, {}))
        assert triggers["workflow_dispatch"]["inputs"]["pr_number"]["required"]
        assert "github.ref == 'refs/heads/main'" in self.release["prepare"]["if"]
        assert "authguard authguard-web authguard-charts" in source
        assert "index:org.opencontainers.image.version=" in source
        assert "sort_by(.digest)" in source
        assert "ghcr.io/wl4g/ci/" not in source
        assert "--dependency-update" not in source
        self.details.append(
            "Both real E2E backends depend on published multiarch dirty images; Release reuses descriptors and has no code build step."
        )

    def _write_api_fixture(self) -> None:
        # gh is the only substituted executable. Git, Bash, jq, Helm and Node run normally.
        script = self.bin / "gh"
        script.write_text(
            """#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
path = next(arg for arg in args if arg.startswith(("/repos/", "/users/", "/orgs/", "repos/"))).split("?", 1)[0]
path = "/" + path.lstrip("/")
method = args[args.index("--method") + 1] if "--method" in args else "GET"
fixture = Path(os.environ["AUTHGUARD_API_FIXTURE"])
data = json.loads(fixture.read_text())
with open(os.environ["AUTHGUARD_API_CALLS"], "a") as log:
    log.write(json.dumps({"method": method, "path": path, "args": args}) + "\\n")
if data.get("fail") == method + " " + path:
    sys.exit(1)
if method == "DELETE":
    parent, version = path.rsplit("/", 1)
    data[parent] = [item for item in data[parent] if str(item["id"]) != version]
    fixture.write_text(json.dumps(data))
    sys.exit(0)
value = data[path]
if "--jq" in args:
    result = subprocess.run(["jq", "-r", args[args.index("--jq") + 1]], input=json.dumps(value), text=True, capture_output=True)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    sys.exit(result.returncode)
print(json.dumps([value] if "--slurp" in args else value))
"""
        )
        script.chmod(0o755)

    def _prepare_step(self, step_id: str) -> str:
        return next(
            step["run"]
            for step in self.release["prepare"]["steps"]
            if step.get("id") == step_id
        )

    def _init_git(self, name: str) -> tuple[Path, str]:
        repository = self.directory / name
        repository.mkdir()
        for arguments in (
            ["init", "-q"],
            ["config", "user.name", "Release test"],
            ["config", "user.email", "test@localhost"],
        ):
            self._run(["git", *arguments], cwd=repository)
        scripts = repository / ".github/scripts"
        scripts.mkdir(parents=True)
        for script in ("plan-pr.py", "release-version.py"):
            (scripts / script).write_bytes(
                (self.root / ".github/scripts" / script).read_bytes()
            )
        chart = repository / "deploy/helm/authguard"
        chart.mkdir(parents=True)
        (chart / "Chart.yaml").write_text("version: 0.1.0\n")
        (repository / "content").write_text("base\n")
        self._run(["git", "add", "."], cwd=repository)
        self._run(
            ["git", "commit", "-qm", "chore: initialize test repository"], cwd=repository
        )
        base = self._run(["git", "rev-parse", "HEAD"], cwd=repository).strip()
        return repository, base

    def _change_plans(self) -> None:
        repository, base = self._init_git("plan")
        output = Path(self.environment["GITHUB_OUTPUT"])
        plan_ci = next(
            step["run"] for step in self.ci["plan"]["steps"] if step.get("id") == "plan"
        )
        cases = (
            ([("docs: guide", "README.md")], "docs", "none"),
            ([("chore: update handbook", "docs/assets/diagram.svg")], "docs", "none"),
            ([("ci: verify workflow documentation", "README.md")], "checks", "none"),
            ([("ci: tune checks", ".github/workflows/fixture.yml")], "checks", "none"),
            ([("chore: tune ignore rules", ".gitignore")], "checks", "none"),
            ([("fix: verifier fixture", "use-cases/fixture/verifier.py")], "full", "none"),
            ([("fix: authorization", "src/authz/src/auth.rs")], "full", "patch"),
            ([("feat(ui): improve login", "web/src/login.tsx")], "full", "minor"),
            ([("refactor: split services", "src/cmd/src/main.rs")], "full", "major"),
            ([("fix(api)!: replace request", "src/authz/src/api.rs")], "full", "major"),
            (
                [("fix: request\n\nBREAKING CHANGE: use new field", "src/authz/src/api.rs")],
                "full",
                "major",
            ),
            ([("docs: mislabeled runtime change", "src/authz/src/auth.rs")], "full", "patch"),
            ([("chore: update dependencies", "Cargo.lock")], "full", "patch"),
            (
                [
                    ("feat: add provider", "src/authn/src/provider.rs"),
                    ("fix: tune provider", "src/authn/src/provider.rs"),
                    ("docs: describe provider", "README.md"),
                ],
                "full",
                "minor",
            ),
        )
        self._run(["git", "remote", "add", "origin", str(repository)], cwd=repository)
        for commits, mode, bump in cases:
            self._run(["git", "checkout", "--detach", "-q", base], cwd=repository)
            for title, name in commits:
                path = repository / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(title)
                self._run(["git", "add", "--", name], cwd=repository)
                self._run(["git", "commit", "-qm", title], cwd=repository)
            head = self._run(["git", "rev-parse", "HEAD"], cwd=repository).strip()
            self._run(["git", "update-ref", "refs/pull/17/head", head], cwd=repository)
            self._run(["git", "checkout", "--detach", "-q", base], cwd=repository)
            self._run(
                ["git", "merge", "--no-ff", "-qm", "chore: merge test PR", head],
                cwd=repository,
            )
            expected = {"ci_mode": mode, "release_bump": bump}
            for step in (plan_ci, self._prepare_step("plan")):
                output.write_text("")
                self._run(
                    ["bash", "-eo", "pipefail", "-c", step],
                    cwd=repository,
                    env={"BASE_SHA": base, "HEAD_SHA": head},
                )
                actual = dict(line.split("=", 1) for line in output.read_text().splitlines())
                assert actual == expected, (commits, actual)

    def _provenance(self) -> None:
        self.repository, _ = self._init_git("repository")
        self._run(["git", "tag", "v2.3.3"], cwd=self.repository)
        (self.repository / "content").write_text("tested\n")
        self._run(
            ["git", "commit", "-qam", "fix: update tested payload"], cwd=self.repository
        )
        self.head = self._run(["git", "rev-parse", "HEAD"], cwd=self.repository).strip()
        self._run(
            ["git", "update-ref", "refs/pull/17/head", self.head], cwd=self.repository
        )
        self._run(
            ["git", "remote", "add", "origin", str(self.repository)],
            cwd=self.repository,
        )
        runs = {
            "workflow_runs": [
                {
                    "run_number": 1,
                    "id": 101,
                    "head_sha": self.head,
                    "status": "completed",
                    "conclusion": "success",
                    "pull_requests": [{"number": 17}],
                }
            ]
        }
        endpoint = "/repos/wl4g/authguard/actions/workflows/ci.yml/runs"
        jobs_endpoint = "/repos/wl4g/authguard/actions/runs/101/jobs"
        artifacts_endpoint = "/repos/wl4g/authguard/actions/runs/101/artifacts"
        pull_endpoint = "/repos/wl4g/authguard/pulls/17"
        artifact = f"authguard-chart-dirty-pr17-{self.head[:8]}"
        artifacts = {"artifacts": [{"name": artifact, "expired": False}]}
        pull = {
            "number": 17,
            "merged": True,
            "base": {"ref": "main", "repo": {"full_name": "wl4g/authguard"}},
            "head": {"sha": self.head},
            "merge_commit_sha": self.head,
        }
        jobs = [
            {"name": self.ci[job]["name"], "conclusion": "success"}
            for job in (
                "build-and-test",
                "build-arm64",
                "publish-dirty",
                "e2e-kubernetes",
                "e2e-docker",
            )
        ]

        def write_runs() -> None:
            self.fixture.write_text(
                json.dumps(
                    {
                        endpoint: runs,
                        jobs_endpoint: {"jobs": jobs},
                        artifacts_endpoint: artifacts,
                        pull_endpoint: pull,
                    }
                )
            )

        write_runs()
        self.environment["HEAD_SHA"] = self.head
        output = Path(self.environment["GITHUB_OUTPUT"])
        output.write_text("")
        resolve = ["bash", "-eo", "pipefail", "-c", self._prepare_step("pr")]
        self._run(resolve, cwd=self.repository)
        assert output.read_text().splitlines() == [
            "number=17",
            f"head_sha={self.head}",
            f"merge_sha={self.head}",
        ]
        for merged, base_branch in ((False, "main"), (True, "dev")):
            pull["merged"] = merged
            pull["base"]["ref"] = base_branch
            write_runs()
            self._run(resolve, cwd=self.repository, success=False)
        pull["base"]["ref"] = "main"
        write_runs()
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
        )
        outputs = Path(self.environment["GITHUB_OUTPUT"]).read_text()
        assert f"dirty_tag=dirty-pr17-{self.head[:8]}" in outputs
        assert f"dirty_chart_version=0.1.0-dirty.pr17.g{self.head[:8]}" in outputs
        ci_tag = next(
            step["run"]
            for step in self.ci["build-and-test"]["steps"]
            if step.get("id") == "dirty-tag"
        )
        self._run(["bash", "-eo", "pipefail", "-c", ci_tag], cwd=self.repository)
        outputs = Path(self.environment["GITHUB_OUTPUT"]).read_text().splitlines()
        assert f"value=dirty-pr17-{self.head[:8]}" in outputs
        assert f"chart_version=0.1.0-dirty.pr17.g{self.head[:8]}" in outputs
        self._run(
            ["bash", "-eo", "pipefail", "-c", ci_tag],
            cwd=self.repository,
            env={"HEAD_SHA": "01234567" + "a" * 32},
        )
        assert (
            "chart_version=0.1.0-dirty.pr17.g01234567"
            in Path(self.environment["GITHUB_OUTPUT"]).read_text().splitlines()
        )
        self.fixture.write_text(json.dumps({endpoint: {"workflow_runs": []}}))
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
            success=False,
        )
        for conclusion in ("failure", "cancelled", None):
            runs["workflow_runs"].append(
                {
                    "run_number": 2,
                    "id": 102,
                    "head_sha": self.head,
                    "status": "completed" if conclusion else "in_progress",
                    "conclusion": conclusion,
                    "pull_requests": [],
                }
            )
            self.fixture.write_text(json.dumps({endpoint: runs}))
            self._run(
                ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
                cwd=self.repository,
                success=False,
            )
            runs["workflow_runs"].pop()
        runs["workflow_runs"][0]["pull_requests"] = [{"number": 170}]
        write_runs()
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
            success=False,
        )
        # Deleting the merged branch can clear the CI run's PR association.
        runs["workflow_runs"][0]["pull_requests"] = []
        write_runs()
        output.write_text("")
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
        )
        assert f"dirty_tag=dirty-pr17-{self.head[:8]}" in output.read_text().splitlines()
        for name, expired in (
            (f"authguard-chart-dirty-pr170-{self.head[:8]}", False),
            (artifact, True),
        ):
            artifacts["artifacts"] = [{"name": name, "expired": expired}]
            write_runs()
            self._run(
                ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
                cwd=self.repository,
                success=False,
            )
        artifacts["artifacts"] = [{"name": artifact, "expired": False}]
        runs["workflow_runs"][0]["pull_requests"] = [{"number": 17}]
        jobs[-1]["conclusion"] = "skipped"
        write_runs()
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
            success=False,
        )
        jobs[-1]["conclusion"] = "success"
        write_runs()
        (self.repository / "content").write_text("changed after testing")
        self._run(
            ["git", "commit", "-qam", "fix: change merged tree"], cwd=self.repository
        )
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("source")],
            cwd=self.repository,
            success=False,
        )
        self._run(["git", "reset", "--hard", self.head], cwd=self.repository)
        self.details.append(
            "Recovered the PR association from its tested chart artifact and rejected "
            "merge-tree drift, wrong or expired artifacts, and incomplete or skipped CI."
        )

    def _versions(self) -> None:
        output = Path(self.environment["GITHUB_OUTPUT"])
        self._run(["git", "tag", "v10.0.0-rc.1"], cwd=self.repository)
        for bump, version in (
            ("patch", "2.3.4"),
            ("minor", "2.4.0"),
            ("major", "3.0.0"),
        ):
            output.write_text("")
            self._run(
                ["bash", "-eo", "pipefail", "-c", self._prepare_step("version")],
                cwd=self.repository,
                env={"RELEASE_BUMP": bump},
            )
            assert f"version={version}\n" in output.read_text()
            assert "published=false" in output.read_text()
        self._run(
            ["git", "update-ref", "refs/remotes/origin/main", self.head],
            cwd=self.repository,
        )
        recover = {"RECOVERY": "true", "RELEASE_BUMP": "patch"}
        version_step = ["bash", "-eo", "pipefail", "-c", self._prepare_step("version")]
        output.write_text("")
        self._run(version_step, cwd=self.repository, env=recover)
        assert "version=2.3.4\n" in output.read_text()
        self._run(
            ["git", "update-ref", "refs/remotes/origin/main", "HEAD^1"],
            cwd=self.repository,
        )
        self._run(version_step, cwd=self.repository, env=recover, success=False)
        self._run(
            ["git", "commit", "--allow-empty", "-qm", "chore: test a newer release"],
            cwd=self.repository,
        )
        self._run(["git", "tag", "v2.3.5"], cwd=self.repository)
        self._run(
            ["git", "update-ref", "refs/remotes/origin/main", "HEAD"],
            cwd=self.repository,
        )
        self._run(["git", "checkout", "--detach", "-q", self.head], cwd=self.repository)
        self._run(version_step, cwd=self.repository, env=recover, success=False)
        self._run(["git", "tag", "v2.3.4"], cwd=self.repository)
        output.write_text("")
        self._run(
            ["bash", "-eo", "pipefail", "-c", self._prepare_step("version")],
            cwd=self.repository,
            env={**recover, "RELEASE_BUMP": "major"},
        )
        assert (
            "version=2.3.4\n" in output.read_text()
            and "published=true" in output.read_text()
        )
        self.details.append(
            "Versions ignore prerelease tags. Recovery checks main ancestry, "
            "rejects superseded releases, and reuses an existing stable tag."
        )

    def _chart(self) -> None:
        source = self.root / "deploy/helm/authguard"
        dirty = "0.1.0-dirty.pr17.g01234567"
        self._run(
            [
                "helm",
                "package",
                str(source),
                "--destination",
                str(self.directory),
                "--version",
                dirty,
                "--app-version",
                "dirty-pr17-01234567",
            ]
        )
        with tarfile.open(self.directory / f"authguard-charts-{dirty}.tgz") as archive:
            archive.extractall(self.directory / "tested", filter="data")
        tested = self.directory / "tested/authguard-charts"
        self._run(
            [
                "helm",
                "package",
                str(tested),
                "--destination",
                str(self.directory),
                "--version",
                "2.3.4",
                "--app-version",
                "2.3.4",
            ]
        )

        def contents(path: Path) -> dict[str, bytes]:
            with tarfile.open(path) as archive:
                return {
                    member.name: archive.extractfile(member).read()
                    for member in archive.getmembers()
                    if member.isfile()
                }

        before = contents(self.directory / f"authguard-charts-{dirty}.tgz")
        after = contents(self.directory / "authguard-charts-2.3.4.tgz")
        metadata = yaml.safe_load(after.pop("authguard-charts/Chart.yaml"))
        before.pop("authguard-charts/Chart.yaml")
        assert metadata["version"] == metadata["appVersion"] == "2.3.4"
        assert before == after
        assert (
            yaml.safe_load((source / "values.yaml").read_text())["nameOverride"]
            == "authguard"
        )
        self.details.append(
            f"Real Helm promotion changed only Chart.yaml version metadata; {len(after)} archived payload files remained byte-identical."
        )

    def _cleanup_data(self) -> dict:
        versions = []
        for number, letter in enumerate("abcd", 1):
            versions.append(
                {
                    "id": number,
                    "metadata": {"container": {"tags": [f"dirty-pr17-{letter * 8}"]}},
                }
            )
        versions.extend(
            [
                {"id": 5, "metadata": {"container": {"tags": ["2.3.4", "latest"]}}},
                {
                    "id": 6,
                    "metadata": {"container": {"tags": ["dirty-pr170-eeeeeeee"]}},
                },
                {"id": 7, "metadata": {"container": {"tags": []}}},
            ]
        )
        data = {
            "/repos/wl4g/authguard/pulls/17": {"merged": True},
            "/users/wl4g": {"type": "User"},
        }
        for package in ("authguard", "authguard-web", "authguard-charts"):
            own = json.loads(json.dumps(versions))
            if package.endswith("charts"):
                for item in own[:4]:
                    item["metadata"]["container"]["tags"] = [
                        f"0.{item['id']}.0-dirty.pr17.g{chr(96 + item['id']) * 8}"
                    ]
            data[f"/users/wl4g/packages/container/{package}/versions"] = own
        return data

    def _cleanup_command(self, success: bool = True) -> str:
        return self._run(
            [
                "bash",
                str(self.root / ".github/scripts/cleanup-ghcr-dirty-images.sh"),
                "wl4g/authguard",
                "17",
                "wl4g",
                "authguard",
                "authguard-web",
                "authguard-charts",
            ],
            success=success,
        )

    def _cleanup(self) -> None:
        data = self._cleanup_data()
        for package in ("authguard", "authguard-web", "authguard-charts"):
            tag = (
                "0.1.0-dirty.pr16.gffffffff"
                if package.endswith("charts")
                else "dirty-pr16-ffffffff"
            )
            data[f"/users/wl4g/packages/container/{package}/versions"].append(
                {"id": 8, "metadata": {"container": {"tags": [tag]}}}
            )
        self.fixture.write_text(json.dumps(data))
        command = self.release["cleanup-dirty-images"]["steps"][-1]["run"]
        result = self._run(
            ["bash", "-eo", "pipefail", "-c", command],
            cwd=self.root,
        )
        assert "12 version(s) deleted, 0 failure(s)" in result
        remaining = json.loads(self.fixture.read_text())
        for package in ("authguard", "authguard-web", "authguard-charts"):
            assert [
                version["id"]
                for version in remaining[
                    f"/users/wl4g/packages/container/{package}/versions"
                ]
            ] == [5, 6, 7, 8]
        self.details.append(
            "Without any commit/CI history APIs, actual release cleanup removed all 12 versions belonging to this PR; stable tags, other PR versions (including earlier PRs) and untagged platform manifests survived."
        )

    def _cleanup_failures(self) -> None:
        assert "0 version(s) deleted, 0 failure(s)" in self._cleanup_command()
        data = self._cleanup_data()
        endpoint = "/users/wl4g/packages/container/authguard/versions"
        data[endpoint][0]["metadata"]["container"]["tags"].append("2.3.4")
        self.fixture.write_text(json.dumps(data))
        assert "Refusing to delete" in self._cleanup_command(success=False)
        assert json.loads(self.fixture.read_text())[endpoint][0]["id"] == 1
        for failure in ("GET " + endpoint, "DELETE " + endpoint + "/1"):
            data = self._cleanup_data()
            data["fail"] = failure
            self.fixture.write_text(json.dumps(data))
            self._cleanup_command(success=False)
        data = self._cleanup_data()
        data["/repos/wl4g/authguard/pulls/17"]["merged"] = False
        self.fixture.write_text(json.dumps(data))
        self.calls.write_text("")
        self._cleanup_command(success=False)
        assert not any(
            json.loads(line)["method"] == "DELETE"
            for line in self.calls.read_text().splitlines()
        )
        self.details.append(
            "Repeat cleanup is a no-op; shared official tags are retained, API failures fail the job, and unmerged PRs cannot trigger deletion."
        )

    def _comments(self) -> None:
        env = {
            "GH_TOKEN": "fixture",
            "AUTHGUARD_PR_NUMBER": "17",
            "AUTHGUARD_COMMENT_KIND": "release",
            "AUTHGUARD_COMMENT_PHASE": "final",
            "AUTHGUARD_RUN_URL": "https://github.com/wl4g/authguard/actions/runs/1",
            "AUTHGUARD_COMMENT_DRY_RUN": "true",
            "AUTHGUARD_PREPARE_RESULT": "success",
            "AUTHGUARD_RELEASE_RESULT": "success",
            "AUTHGUARD_RELEASE_VERSION": "2.3.4",
            "AUTHGUARD_RELEASE_TAG": "v2.3.4",
        }
        script = self.root / ".github/scripts/upsert-pr-status-comment.mjs"
        for result in ("success", "failure", "skipped"):
            message = self._run(
                ["node", str(script)], env={**env, "AUTHGUARD_CLEANUP_RESULT": result}
            )
            assert ("Release completed successfully" in message) == (
                result == "success"
            )
            assert "ghcr.io/wl4g/authguard-charts" in message
        self.details.append(
            "Rendered release status distinguishes published artifacts from successful dirty cleanup."
        )
