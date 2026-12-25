"""A stand-in for the docker program, for `Docker(runner)`.

It answers like a daemon where everything works and records what it was asked.
What it cannot show is that docker itself behaves this way: run `labctl up
juice-shop` by hand once before trusting a change.
"""

from __future__ import annotations

import json
import subprocess

from labctl.docker_backend import MASQUERADE

TWO_WORDS = ("network", "container")


def verb(args: list[str]) -> str:
    return " ".join(args[:2] if args[0] in TWO_WORDS else args[:1])


def container(name="labctl-juice-shop", networks=None, ports=None, **host) -> dict:
    """What `docker container inspect` says of a target `start` made."""
    return {"Name": f"/{name}", "State": {"Running": True},
            "HostConfig": {"Dns": ["127.0.0.1"], "Privileged": False, "CapAdd": None,
                           "CapDrop": ["CAP_NET_RAW"], **host},
            "NetworkSettings": {
                "Networks": dict.fromkeys([name] if networks is None else networks, {}),
                "Ports": published("127.0.0.1:3000") if ports is None else ports}}


def published(*bindings: str, port="3000/tcp") -> dict:
    pairs = (b.rpartition(":") for b in bindings)
    return {port: [{"HostIp": ip, "HostPort": host} for ip, _, host in pairs]}


def network(name="labctl-juice-shop", **changes) -> dict:
    return {"Name": name, "EnableIPv6": False, "Options": {MASQUERADE: "false"},
            "IPAM": {"Config": [{"Subnet": "172.30.0.0/28", "Gateway": "172.30.0.1",
                                 "AuxiliaryAddresses": {"DefaultGatewayIPv4": "172.30.0.2"}}]},
            "Containers": {"id": {}}, **changes}


class FakeDocker:
    """`running` is what `ps` lists, as (container name, image)."""

    def __init__(self, running=(), containers=None, networks=None,
                 subnet="172.30.0.0/16 ", fail=None):
        self.calls: list[list[str]] = []
        self.running = list(running)
        self.containers = [container()] if containers is None else containers
        self.networks = [network()] if networks is None else networks
        self.subnet = subnet
        self.fail = fail  # a verb that breaks, or a call that does

    def __call__(self, args, merge=False):
        self.calls.append(args)
        command = verb(args)
        if self.fail in (command, args):
            return self.reply(args, code=1, err="it broke")
        if command == "ps" and "--all" in args:   # looking for what a `run` made
            made = any(c[0] == "run" and args[-1] == f"label={c[c.index('--label') + 1]}"
                       for c in self.calls)
            return self.reply(args, "c0ffee\n" * (made and self.fail != "run"))
        if command == "ps":
            return self.reply(args, "".join(f"{n}\t{i}\n" for n, i in self.running))
        if command == "network inspect" and "Subnet" in args[3]:
            return self.reply(args, self.subnet)
        if command in ("container inspect", "network inspect"):
            known = self.containers if args[0] == "container" else self.networks
            found = [one for one in known if one["Name"].removeprefix("/") in args[4:]]
            missing = len(found) < len(args[4:])
            return self.reply(args, "".join(json.dumps(one) + "\n" for one in found),
                              code=int(missing), err=f"Error: No such {args[0]}" * missing)
        if command == "run":
            return self.reply(args, "c0ffee\n")
        if command == "network prune":
            return self.reply(args, "Deleted Networks:\n" + args[-1].rpartition("=")[2] + "\n")
        return self.reply(args)

    @staticmethod
    def reply(args, out="", code=0, err=""):
        return subprocess.CompletedProcess(args, code, out, err)

    def verbs(self) -> list[str]:
        return [verb(call) for call in self.calls]
