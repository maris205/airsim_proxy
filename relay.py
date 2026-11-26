"""Publish or access an AirSim RPC endpoint through the managed SSH relay."""

import argparse
import base64
import binascii
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

LOOPBACK = "127.0.0.1"
PUBLISH_USER = "relay-publish"
ACCESS_USER = "relay-access"
ED25519_HEADER = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def session_port(value):
    port = port_number(value)
    if not 20000 <= port <= 59999:
        raise ValueError("session port must be between 20000 and 59999")
    return port


def parse_key(value):
    fields = value.split() if isinstance(value, str) else []
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("expected an OpenSSH Ed25519 public key")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except binascii.Error as error:
        raise ValueError("invalid Ed25519 public key encoding") from error
    if not blob.startswith(ED25519_HEADER) or len(blob) != len(ED25519_HEADER) + 32:
        raise ValueError("invalid Ed25519 public key")
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def configure(args):
    sessions = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
    if not isinstance(sessions, list) or not sessions:
        raise ValueError("sessions.json must contain a nonempty array")

    rules = {PUBLISH_USER: [], ACCESS_USER: []}
    used_names, used_ports, used_keys = set(), set(), set()
    for session in sessions:
        if not isinstance(session, dict):
            raise ValueError("every session must be an object")
        name = session.get("name")
        port = session.get("port")
        if not isinstance(name, str) or not name.strip() or name in used_names:
            raise ValueError("every session needs a unique nonempty name")
        if type(port) is not int or port in used_ports:
            raise ValueError("session {} needs a unique integer port".format(name))
        session_port(port)
        used_names.add(name)
        used_ports.add(port)

        access_keys = session.get("accessKeys")
        if not isinstance(access_keys, list) or not access_keys:
            raise ValueError("session {} needs at least one access public key".format(name))
        for user, permission, keys in (
            (PUBLISH_USER, "permitlisten", [session.get("publishKey")]),
            (ACCESS_USER, "permitopen", access_keys),
        ):
            for key in keys:
                public_key = parse_key(key)
                if public_key in used_keys:
                    raise ValueError("use a different public key for each session and role")
                used_keys.add(public_key)
                rules[user].append(
                    'restrict,port-forwarding,{}="{}:{}" {}\n'.format(
                        permission, LOOPBACK, port, public_key
                    )
                )

    for user, lines in rules.items():
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="ascii", newline="\n", dir=args.output, delete=False
        ) as output:
            temporary_path = Path(output.name)
            try:
                output.writelines(lines)
                output.close()
                temporary_path.chmod(0o644)
                temporary_path.replace(args.output / user)
            finally:
                temporary_path.unlink(missing_ok=True)

    print("Configured {} AirSim session(s).".format(len(sessions)), flush=True)
    return 0


def ssh_forward_command(*, executable, server, server_port, user, direction,
                        source_port, target_port, identity, known_hosts, batch_mode):
    identity = identity.resolve(strict=True)
    known_hosts = known_hosts.resolve(strict=True).as_posix()
    if not identity.is_file() or not Path(known_hosts).is_file():
        raise ValueError("identity and known-hosts must be files")
    if any(character in known_hosts for character in ('"', "\n", "\r", "%")):
        raise ValueError("unsupported character in known-hosts path")
    if not server or server.startswith("-") or any(
        not (character.isascii() and (character.isalnum() or character in ".-"))
        for character in server
    ):
        raise ValueError("server must be a DNS name or IPv4 address")
    if not user or any(
        not (character.isascii() and (character.isalnum() or character in "-_"))
        for character in user
    ):
        raise ValueError("invalid SSH username")

    return [
        executable, "-F", "none", "-NT", "-p", str(server_port),
        "-i", str(identity), "-o", "IdentitiesOnly=yes",
        "-o", ("BatchMode=yes" if batch_mode else "BatchMode=no"),
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=none",
        "-o", 'UserKnownHostsFile="{}"'.format(known_hosts),
        "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=8",
        "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
        direction, "{}:{}:{}:{}".format(LOOPBACK, source_port, LOOPBACK, target_port),
        "{}@{}".format(user, server),
    ]


def connect(args):
    if args.command == "publish":
        user, direction = PUBLISH_USER, "-R"
        source_port, target_port = args.session_port, args.rpc_port
        description = "AirSim RPC on {}:{}".format(LOOPBACK, args.rpc_port)
    else:
        user, direction = ACCESS_USER, "-L"
        source_port, target_port = args.rpc_port, args.session_port
        description = "SDK endpoint {}:{}".format(LOOPBACK, args.rpc_port)

    command = ssh_forward_command(
        executable=args.ssh, server=args.server, server_port=args.server_port,
        user=user, direction=direction, source_port=source_port, target_port=target_port,
        identity=args.identity, known_hosts=args.known_hosts, batch_mode=args.reconnect,
    )
    print("{} via {}:{} (session {}). Ctrl+C to stop.".format(
        description, args.server, args.server_port, args.session_port
    ), flush=True)

    while True:
        result = subprocess.run(command, check=False)
        if not args.reconnect:
            return result.returncode
        print("SSH exited ({}). Reconnecting in 3 seconds.".format(result.returncode),
              file=sys.stderr, flush=True)
        time.sleep(3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("configure", help="generate SSH permissions for the relay")
    config.add_argument("manifest", type=Path)
    config.add_argument("output", type=Path)
    config.set_defaults(action=configure)

    for role, help_text in (
        ("publish", "connect from the AirSim machine"),
        ("access", "open a local SDK port for an authorized caller"),
    ):
        connection = commands.add_parser(role, help=help_text)
        connection.add_argument("--server", required=True)
        connection.add_argument("--server-port", type=port_number, default=2222)
        connection.add_argument("--session-port", type=session_port, required=True)
        connection.add_argument("--rpc-port", type=port_number, default=41451)
        connection.add_argument("--identity", type=Path, required=True)
        connection.add_argument("--known-hosts", type=Path, required=True)
        connection.add_argument("--ssh", default="ssh", help="OpenSSH client executable")
        connection.add_argument("--reconnect", action="store_true",
                                help="retry with batch authentication (use ssh-agent for passphrases)")
        connection.set_defaults(action=connect)

    args = parser.parse_args()
    try:
        return args.action(args)
    except (ValueError, OSError) as error:
        print("AirSim relay: {}".format(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())