"""Deployment-check controls: real UDP and peer processes, no SSH or public network."""
import asyncio
import sys
from pathlib import Path

import pytest

from examples.demo_suite import udpMappingCheck as demo


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["combined", "separate-port", "split", "wrong-observation"])
async def test_mapping_peer_protocol(mode, monkeypatch, capsys):
    roles = []
    children = []

    async def local_peer(destination, port, token, role):
        roles.append(role)
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-u", "udpMappingPeer.py", str(port), token, role, cwd=Path(demo.__file__).parent,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        children.append(child)
        return child

    monkeypatch.setattr(demo, "_start_peer", local_peer)
    split = mode in ("split", "wrong-observation")
    check = demo.check(
        "discovery", "127.0.0.1", 0, separate_peer_port=mode == "separate-port",
        application_peer=("application", "127.0.0.1", 0) if split else None,
        allow_unchecked_udp=True,
    )
    if mode == "wrong-observation":
        resolve = demo.taps.Preconnection.resolve

        async def incorrect_candidate(pre):
            candidates, remotes = await resolve(pre)
            candidates[0].port = 0
            return candidates, remotes

        monkeypatch.setattr(demo.taps.Preconnection, "resolve", incorrect_candidate)
        with pytest.raises(ValueError, match="differs from discovery"):
            await check
        assert "PASS" not in capsys.readouterr().out
    else:
        await check
        assert "translation observed: no" in capsys.readouterr().out
        assert all(child.returncode == 0 for child in children)
    assert roles == (["discovery", "application"] if split else [mode])
    assert all(child.returncode is not None for child in children)


@pytest.mark.parametrize("extra", [
    ["--peer-ssh", "peer"],
    ["--peer-ssh", "peer", "--peer-address", "192.0.2.1", "--peer-port", "7778"],
    ["--peer-ssh", "peer", "--peer-address", "192.0.2.2", "--peer-port", "7778", "--separate-peer-port"],
])
def test_rejects_ambiguous_topology(extra):
    with pytest.raises(SystemExit) as error:
        demo.parse_args(["--ssh", "stun", "--address", "192.0.2.1", "--port", "7778", *extra])
    assert error.value.code == 2
