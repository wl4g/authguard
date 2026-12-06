"""Native OpenLDAP fixture material; slapd assigns directory UUIDs."""

from __future__ import annotations

import base64
from functools import cache
import secrets
import shlex
import time
from util.constant import E2EOtherDefinitions

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class E2ELdap:
    @classmethod
    @cache
    def password_hash(cls, password: str) -> str:
        """Keep bootstrap hashes stable within one runner process."""
        salt = secrets.token_bytes(16)
        digest = Argon2id(
            salt=salt, length=32, iterations=3, lanes=1, memory_cost=65536
        ).derive(password.encode())
        encoded_salt = base64.b64encode(salt).decode().rstrip("=")
        encoded_digest = base64.b64encode(digest).decode().rstrip("=")
        return (
            "{ARGON2}$argon2id$v=19$m=65536,t=3,p=1$"
            + encoded_salt
            + "$"
            + encoded_digest
        )

    @classmethod
    def modify(cls, infrastructure, ldif: str) -> None:
        """Apply an administrative LDIF through the real directory's TLS API."""
        encoded = base64.b64encode(ldif.encode()).decode()
        cls._execute(
            infrastructure, "ldapmodify", f"printf '%s' '{encoded}' | base64 -d | "
        )

    @classmethod
    def _execute(cls, infrastructure, operation: str, stdin="", allowed_codes=None):
        admin_dn = shlex.quote(
            E2EOtherDefinitions.values(infrastructure.environment)["ldap"]["adminDn"]
        )
        endpoint = shlex.quote(
            "ldaps://" + infrastructure.internal_hostname(infrastructure.ldap_service) + ":636"
        )
        script = (
            "umask 077; password_file=$(mktemp); trap 'rm -f \"$password_file\"' EXIT; "
            'printf "%s" "$LDAP_INIT_ROOT_USER_PW" > "$password_file"; '
            "export LDAPTLS_CACERT=/run/secrets/ldap/ca.crt LDAPTLS_REQCERT=demand; "
            f"{stdin}{operation} -x -H {endpoint} "
            f'-D {admin_dn} -y "$password_file"'
        )
        if infrastructure.backend == "kubernetes":
            return infrastructure._run(
                (
                    "kubectl",
                    "exec",
                    "-n",
                    infrastructure.namespace,
                    "deployment/" + infrastructure.ldap_service,
                    "--",
                    "sh",
                    "-ec",
                    script,
                ),
                allowed_codes=allowed_codes,
            )
        return infrastructure._compose(
            "exec", "-T", "ldap", "sh", "-ec", script, allowed_codes=allowed_codes
        )

    @classmethod
    def restart(cls, infrastructure) -> None:
        """Preserve directory data while restarting its owned process."""
        if infrastructure.backend == "kubernetes":
            infrastructure._run(
                (
                    "kubectl",
                    "rollout",
                    "restart",
                    "deployment/" + infrastructure.ldap_service,
                    "-n",
                    infrastructure.namespace,
                )
            )
            infrastructure.wait_for_deployment(infrastructure.ldap_service)
        else:
            infrastructure._compose("restart", "ldap")
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            ready = cls._execute(infrastructure, "ldapwhoami", allowed_codes={0, 1, 255})
            if ready.return_code == 0:
                return
            time.sleep(0.5)
        raise RuntimeError("restarted directory did not accept a verified LDAPS bind")
