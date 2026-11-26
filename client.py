"""Publish a local AirSim RPC port and print its allocated public endpoint."""

import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

from relay import LOOPBACK, parse_key, port_number, ssh_forward_command


class ApiError(RuntimeError):
    def __init__(self, status, message):
        self.status = status
        super().__init__("HTTP {}: {}".format(status, message))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class ApiClient:
    def __init__(self, url, ca_file):
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.path not in ("", "/") or parsed.query
                or parsed.fragment):
            raise ValueError("API URL must be an HTTPS origin")
        self.url = url.rstrip("/")
        tls = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=tls))

    def call(self, method, path, token, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = Request(
            self.url + path,
            method=method,
            data=data,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        # Creating a mapping is retryable only when the caller supplies an idempotency key.
        creates_mapping = method == "POST" and path == "/v1/mappings"
        has_request_id = isinstance(body, dict) and bool(body.get("request_id"))
        attempts = 1 if creates_mapping and not has_request_id else 3
        for attempt in range(attempts):
            try:
                with self.opener.open(request, timeout=8) as response:
                    return None if response.status == 204 else json.load(response)
            except HTTPError as error:
                with error:
                    message = error.read(4096).decode("utf-8", errors="replace")
                raise ApiError(error.code, message) from error
            except (URLError, TimeoutError, ConnectionError) as error:
                reason = error.reason if isinstance(error, URLError) else error
                if attempt + 1 == attempts or isinstance(reason, ssl.SSLCertVerificationError):
                    raise
                time.sleep(0.5 * (attempt + 1))


def wait_for_mapping(api, path, token, command, mapping, local_port):
    ssh = None
    deadline = time.monotonic() + 35
    renew_at = time.monotonic() + min(mapping["ttl_seconds"] / 3, 60)
    next_attempt = 0
    ready = False
    try:
        while True:
            now = time.monotonic()
            if not ready and now >= deadline:
                raise RuntimeError("SSH publisher did not become ready")
            if (ssh is None or ssh.poll() is not None) and now >= next_attempt:
                if ssh is not None:
                    if ready:
                        try:
                            api.call("GET", path, token)
                        except ApiError as error:
                            if error.status in (401, 404):
                                print("Mapping released or expired.", file=sys.stderr)
                                return
                            if error.status < 500:
                                raise
                        except (URLError, TimeoutError):
                            pass
                    print("SSH connection closed; reconnecting.", file=sys.stderr)
                ssh = subprocess.Popen(command, stdout=subprocess.DEVNULL)
                next_attempt = now + 3

            if now >= renew_at or not ready:
                try:
                    status = api.call("POST" if ready else "GET",
                                      path + "/renew" if ready else path, token)
                except ApiError as error:
                    if error.status < 500:
                        raise
                    print(error, file=sys.stderr)
                    time.sleep(2)
                    continue
                except (URLError, TimeoutError) as error:
                    print(error, file=sys.stderr)
                    time.sleep(2)
                    continue
                if not ready and status["status"] == "online":
                    ready = True
                    print(json.dumps({
                        "mapping_id": status["id"],
                        "local_port": local_port,
                        "public_host": status.get("public_host") or status["public_ip"],
                        "public_ip": status.get("public_ip"),
                        "public_port": status["public_port"],
                        "address": status["address"],
                    }), flush=True)
                renew_at = time.monotonic() + min(status["ttl_seconds"] / 3, 60)
            time.sleep(0.5)
    finally:
        if ssh is not None and ssh.poll() is None:
            with suppress(OSError):
                ssh.terminate()
            try:
                ssh.wait(timeout=3)
            except subprocess.TimeoutExpired:
                ssh.kill()
                ssh.wait()


def publish(args):
    token = (args.token_file.read_text(encoding="utf-8-sig").strip() if args.token_file
             else os.environ.get("AIRSIM_RELAY_DEPLOY_TOKEN"))
    if not token:
        raise ValueError("use --token-file or AIRSIM_RELAY_DEPLOY_TOKEN")
    api = ApiClient(args.api, args.ca_file)
    with socket.create_connection((LOOPBACK, args.local_port), timeout=3):
        pass

    with tempfile.TemporaryDirectory(prefix="airsim-publisher-") as temporary:
        identity = Path(temporary) / "publisher"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(identity)],
            check=True,
        )
        request = {
            "request_id": uuid.uuid4().hex,
            "public_key": identity.with_suffix(".pub").read_text(encoding="ascii"),
            "ttl_seconds": args.ttl_seconds,
        }
        if args.allow_source:
            request["allowed_sources"] = args.allow_source
        mapping = api.call("POST", "/v1/mappings", token, request)
        path = "/v1/mappings/" + mapping["id"]
        lease_token = mapping["lease_token"]
        try:
            publisher = mapping["publisher"]
            host = publisher["host"]
            port = port_number(publisher["port"])
            key = parse_key(publisher["host_key"])
            known_hosts = Path(temporary) / "known_hosts"
            known_hosts.write_text("[{}]:{} {}\n".format(host, port, key), encoding="ascii")
            command = ssh_forward_command(
                executable="ssh", server=host, server_port=port, user=publisher["user"],
                direction="-R", source_port=port_number(publisher["listen_port"]),
                target_port=args.local_port, identity=identity, known_hosts=known_hosts,
                batch_mode=True,
            )
            wait_for_mapping(api, path, lease_token, command, mapping, args.local_port)
        finally:
            try:
                api.call("DELETE", path, lease_token)
            except ApiError as error:
                if error.status not in (401, 404):
                    print("Could not release mapping immediately: {}".format(error), file=sys.stderr)
            except (URLError, TimeoutError, OSError) as error:
                print("Could not release mapping immediately: {}".format(error), file=sys.stderr)


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    client = commands.add_parser("publish", help="allocate and run a public mapping")
    client.add_argument("--api", required=True, help="HTTPS API origin")
    client.add_argument("--local-port", type=port_number, default=41451)
    client.add_argument("--token-file", type=Path, help="deploy token file")
    client.add_argument("--ca-file", type=Path, help="CA certificate for private TLS")
    client.add_argument("--allow-source", action="append",
                        help="IPv4 address or CIDR, repeat as needed; default is the API peer IP")
    client.add_argument("--ttl-seconds", type=int, default=3600,
                        help="lease duration in seconds, renewed while the client is active")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt)
    try:
        publish(args)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print("AirSim publisher: {}".format(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())