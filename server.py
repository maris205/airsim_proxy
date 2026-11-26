"""Allocate IPv4 AirSim endpoints and forward them over authenticated SSH."""

import argparse
import asyncio
from contextlib import AsyncExitStack, suppress
from dataclasses import asdict, dataclass, replace
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
from pathlib import Path
import secrets
import ssl
import tempfile
import time
import uuid

import asyncssh
from aiohttp import web

from relay import LOOPBACK, parse_key, port_number

LOG = logging.getLogger("airsim-relay")
MAX_CONNECTIONS = 32
MIN_TTL = 60
MAX_TTL = 86400


@dataclass(frozen=True)
class Lease:
    id: str
    request_id: str
    port: int
    public_key: str
    allowed_sources: list
    ttl_seconds: int
    expires_at: float

    def live(self):
        return self.expires_at > time.time()


def write_atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def write_state(path, leases):
    write_atomic(path, json.dumps([asdict(lease) for lease in leases.values()]).encode("utf-8"))


def source_networks(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 32:
        raise ValueError("provide one to 32 IPv4 source addresses or CIDRs")
    if any(not isinstance(value, str) for value in values):
        raise ValueError("source addresses must be strings")
    networks = list(ipaddress.collapse_addresses(
        ipaddress.IPv4Network(value, strict=False) for value in values
    ))
    if any(network.prefixlen == 0 for network in networks):
        raise ValueError("a raw AirSim TCP endpoint needs a bounded source network")
    return [str(network) for network in networks]


class Registry:
    def __init__(self, state, ports):
        self.path = state
        self.ports = ports
        self.agents = {}
        try:
            saved = json.loads(state.read_text(encoding="utf-8"))
        except FileNotFoundError:
            saved = []
        leases = [Lease(**entry) for entry in saved if entry["expires_at"] > time.time()]
        if any(lease.port not in ports for lease in leases):
            raise ValueError("configured port pool must contain all active leases")
        if len({lease.port for lease in leases}) != len(leases):
            raise ValueError("relay state contains duplicate public ports")
        self.leases = {lease.id: lease for lease in leases}

    def active(self, lease_id):
        lease = self.leases.get(lease_id)
        return lease if lease is not None and lease.live() else None

    def commit(self, leases):
        write_state(self.path, leases)
        self.leases = leases

    def create(self, request_id, public_key, networks, ttl):
        self.expire()
        for lease in self.leases.values():
            if lease.request_id == request_id:
                if (lease.public_key, lease.allowed_sources, lease.ttl_seconds) != (
                    public_key, networks, ttl
                ):
                    raise web.HTTPConflict(text="request_id already has a different mapping")
                return lease
        allocated = {lease.port for lease in self.leases.values()}
        port = next((port for port in self.ports if port not in allocated), None)
        if port is None:
            raise web.HTTPServiceUnavailable(text="no available public ports")
        lease = Lease(uuid.uuid4().hex, request_id, port, public_key, networks,
                      ttl, time.time() + ttl)
        self.commit({**self.leases, lease.id: lease})
        LOG.info("allocated mapping %s on TCP %s", lease.id, lease.port)
        return lease

    def renew(self, lease):
        updated = replace(lease, expires_at=time.time() + lease.ttl_seconds)
        self.commit({**self.leases, lease.id: updated})
        return updated

    def remove(self, lease_ids):
        to_remove = set(lease_ids)
        if not to_remove:
            return
        self.commit({key: value for key, value in self.leases.items() if key not in to_remove})
        for lease_id in to_remove:
            agent = self.agents.get(lease_id)
            if agent:
                agent.close()
                agent.connection.close()
            LOG.info("released mapping %s", lease_id)

    def expire(self):
        self.remove(lease.id for lease in self.leases.values() if not lease.live())


class ForwardRegistration(asyncssh.SSHListener):
    """Register the SSH connection which owns a public listener."""

    def __init__(self, registry, lease, connection):
        super().__init__()
        self.registry = registry
        self.lease = lease
        self.connection = connection
        self.networks = tuple(ipaddress.IPv4Network(value) for value in lease.allowed_sources)
        self.streams = set()
        self.closed = asyncio.Event()

    def get_port(self):
        return self.lease.port

    def close(self):
        if self.closed.is_set():
            return
        self.closed.set()
        if self.registry.agents.get(self.lease.id) is self:
            del self.registry.agents[self.lease.id]
        for task in tuple(self.streams):
            task.cancel()

    async def wait_closed(self):
        await self.closed.wait()


class Publisher(asyncssh.SSHServer):
    def __init__(self, registry):
        self.registry = registry
        self.registration = None

    def connection_made(self, connection):
        self.connection = connection

    def connection_lost(self, exc):
        if self.registration:
            self.registration.close()

    def begin_auth(self, username):
        self.lease_id = username
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        lease = self.registry.active(username)
        return lease is not None and key.export_public_key().strip() == lease.public_key.encode("ascii")

    def server_requested(self, listen_host, listen_port):
        lease = self.registry.active(self.lease_id)
        if lease is None or (listen_host, listen_port) != (LOOPBACK, lease.port):
            return False
        if lease.id in self.registry.agents:
            return False
        self.registration = ForwardRegistration(self.registry, lease, self.connection)
        self.registry.agents[lease.id] = self.registration
        return self.registration


async def copy_stream(source, destination):
    while data := await source.read(65536):
        destination.write(data)
        await destination.drain()
    destination.write_eof()


async def forward(registry, port, reader, writer):
    agent = None
    remote_writer = None
    try:
        address, source_port = writer.get_extra_info("peername")[:2]
        source = ipaddress.IPv4Address(address)
        lease = next((lease for lease in registry.leases.values()
                      if lease.port == port and lease.live()), None)
        agent = registry.agents.get(lease.id) if lease else None
        if (agent is None or len(agent.streams) >= MAX_CONNECTIONS
                or not any(source in network for network in agent.networks)):
            return
        agent.streams.add(asyncio.current_task())
        remote_reader, remote_writer = await asyncio.wait_for(
            agent.connection.open_connection(LOOPBACK, port, address, source_port, encoding=None),
            timeout=8,
        )
        directions = [
            asyncio.create_task(copy_stream(reader, remote_writer)),
            asyncio.create_task(copy_stream(remote_reader, writer)),
        ]
        try:
            await asyncio.gather(*directions)
        finally:
            for task in directions:
                task.cancel()
            await asyncio.gather(*directions, return_exceptions=True)
    except (OSError, asyncssh.Error):
        LOG.debug("TCP stream ended on %s", port, exc_info=True)
    finally:
        if agent:
            agent.streams.discard(asyncio.current_task())
        if remote_writer:
            remote_writer.close()
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


class Api:
    def __init__(self, registry, public_host, public_ip, ssh_port, host_key, deploy_token):
        self.registry = registry
        self.public_host = public_host
        self.public_ip = public_ip
        self.ssh_port = ssh_port
        self.host_key = host_key
        self.deploy_token = deploy_token.encode("utf-8")

    def lease_token(self, lease):
        return hmac.new(self.deploy_token, lease.id.encode("ascii"), hashlib.sha256).hexdigest()

    def is_token(self, request, expected):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(token.encode("utf-8"), expected)

    def require_lease(self, request):
        lease = self.registry.active(request.match_info["id"])
        if self.is_token(request, self.deploy_token):
            if lease is None:
                raise web.HTTPNotFound(text="mapping not found")
        elif lease is None or not self.is_token(request, self.lease_token(lease).encode("ascii")):
            raise web.HTTPUnauthorized(text="valid mapping token required")
        return lease

    def payload(self, lease):
        return {
            "id": lease.id,
            "public_host": self.public_host,
            "public_ip": self.public_ip,
            "public_port": lease.port,
            "address": "{}:{}".format(self.public_host, lease.port),
            "allowed_sources": lease.allowed_sources,
            "status": "online" if lease.id in self.registry.agents else "pending",
            "expires_at": lease.expires_at,
            "ttl_seconds": lease.ttl_seconds,
        }

    async def create(self, request):
        if not self.is_token(request, self.deploy_token):
            raise web.HTTPUnauthorized(text="valid deploy token required")
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            request_id = uuid.UUID(body["request_id"]).hex if "request_id" in body else uuid.uuid4().hex
            public_key = parse_key(body.get("public_key"))
            networks = source_networks(body.get("allowed_sources", [request.remote]))
            ttl = body.get("ttl_seconds", 3600)
            if type(ttl) is not int or not MIN_TTL <= ttl <= MAX_TTL:
                raise ValueError("ttl_seconds must be between 60 and 86400")
        except (ValueError, TypeError, AttributeError) as error:
            raise web.HTTPBadRequest(text=str(error)) from error
        lease = self.registry.create(request_id, public_key, networks, ttl)
        payload = self.payload(lease)
        payload["lease_token"] = self.lease_token(lease)
        payload["publisher"] = {
            "host": self.public_host,
            "port": self.ssh_port,
            "user": lease.id,
            "host_key": self.host_key,
            "listen_port": lease.port,
        }
        return web.json_response(payload, status=201)

    async def status(self, request):
        return web.json_response(self.payload(self.require_lease(request)))

    async def renew(self, request):
        lease = self.registry.renew(self.require_lease(request))
        return web.json_response(self.payload(lease))

    async def delete(self, request):
        self.registry.remove([self.require_lease(request).id])
        return web.Response(status=204)


async def reap(registry):
    while True:
        await asyncio.sleep(2)
        try:
            registry.expire()
        except OSError:
            LOG.exception("could not persist expired mappings")


async def stop_task(task):
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


async def stop_listener(listener):
    listener.close()
    await listener.wait_closed()


async def stop_agents(registry):
    agents = list(registry.agents.values())
    for agent in agents:
        agent.close()
        agent.connection.close()
    await asyncio.gather(*(agent.connection.wait_closed() for agent in agents))


def port_pool(value):
    first, separator, last = value.partition("-")
    start = port_number(first)
    end = port_number(last) if separator else start
    if not 1 <= end - start + 1 <= 128:
        raise ValueError("public port pool must contain 1 to 128 consecutive ports")
    return range(start, end + 1)


def dns_hostname(value):
    hostname = value.rstrip(".").lower()
    if not hostname or len(hostname) > 253 or any(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
        for label in hostname.split(".")
    ):
        raise argparse.ArgumentTypeError("expected a DNS hostname")
    return hostname


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-hostname", type=dns_hostname,
                        help="DNS name returned in public endpoint and publisher addresses")
    parser.add_argument("--public-ip", type=ipaddress.IPv4Address,
                        help="IPv4 endpoint or optional compatibility metadata")
    parser.add_argument("--api-port", type=port_number, default=12452)
    parser.add_argument("--ssh-port", type=port_number, default=12453)
    parser.add_argument("--public-ports", type=port_pool, default="12454-12455")
    parser.add_argument("--bind", type=ipaddress.IPv4Address, default="0.0.0.0")
    parser.add_argument("--state-dir", type=Path, default=Path("relay-state"))
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    args = parser.parse_args()
    if args.public_hostname is None and args.public_ip is None:
        parser.error("set --public-hostname or --public-ip")
    if (args.api_port == args.ssh_port or args.api_port in args.public_ports
            or args.ssh_port in args.public_ports):
        parser.error("API, SSH and public mapping ports must be distinct")

    if (args.tls_cert is None) != (args.tls_key is None):
        parser.error("--tls-cert and --tls-key must be supplied together")
    args.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    public_ip = str(args.public_ip) if args.public_ip is not None else None
    public_host = args.public_hostname or public_ip
    if args.token_file is None or args.tls_cert is None:
        from server_setup import ensure_tls, ensure_token

        if args.token_file is None:
            args.token_file = ensure_token(args.state_dir)
        if args.tls_cert is None:
            args.tls_cert, args.tls_key = ensure_tls(args.state_dir, public_host)

    token = args.token_file.read_text(encoding="utf-8").strip()
    if len(token) < 32 or not token.isascii() or not token.isprintable() or " " in token:
        parser.error("deploy token must be at least 32 characters without whitespace")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.tls_cert, args.tls_key)
    registry = Registry(args.state_dir / "mappings.json", args.public_ports)
    key_path = args.state_dir / "ssh-host-ed25519"
    if not key_path.exists():
        key = asyncssh.generate_private_key("ssh-ed25519")
        write_atomic(key_path, key.export_private_key())
    host_key = parse_key(asyncssh.read_private_key(key_path).export_public_key().decode("ascii"))
    api = Api(registry, public_host, public_ip, args.ssh_port, host_key, token)

    async def resources(_app):
        async with AsyncExitStack() as stack:
            ssh_server = await asyncssh.listen(
                str(args.bind), args.ssh_port, config=None, server_host_keys=[key_path],
                server_factory=lambda: Publisher(registry), login_timeout=10,
                keepalive_interval=10, keepalive_count_max=3,
            )
            stack.push_async_callback(stop_listener, ssh_server)
            stack.push_async_callback(stop_agents, registry)
            for port in args.public_ports:
                listener = await asyncio.start_server(
                    lambda reader, writer, port=port: forward(registry, port, reader, writer),
                    str(args.bind), port,
                )
                stack.push_async_callback(stop_listener, listener)
            stack.push_async_callback(stop_task, asyncio.create_task(reap(registry)))
            yield

    app = web.Application(client_max_size=16 * 1024)
    app.cleanup_ctx.append(resources)
    app.add_routes([
        web.post("/v1/mappings", api.create),
        web.get("/v1/mappings/{id}", api.status),
        web.post("/v1/mappings/{id}/renew", api.renew),
        web.delete("/v1/mappings/{id}", api.delete),
    ])
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    web.run_app(app, host=str(args.bind), port=args.api_port, ssl_context=tls, access_log=None)


if __name__ == "__main__":
    main()