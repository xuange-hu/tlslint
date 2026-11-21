"""不可达目标：必须先分开"连不上"与"服务器拒绝某个版本"。

旧行为有两个后果，都影响 CI 的可信度：

  1. DNS 打错字 / 目标被墙 → 仍逐个版本试握手（一次 scan 发 34 个连接），
     每次失败都被折成 `ok=False`，于是报告写 "no handshake at TLS 1.3
     succeeded"、fix 写 "Enable TLS 1.3" —— 一条虚构的、怪用户的结论。
  2. 空 finding 列表算出的 grade 是 "A"，退出码 0。也就是说，一个
     根本连不上的域名，会被记录成"通过且评级 A"。

现在：前置一次裸 TCP；不可达即置 `probe.unreachable`、grade "?"、
零 finding、退出码 2，并给出明确原因。
"""

from __future__ import annotations

from tlslint.analyze import audit_probe
from tlslint.cli import _exit_code
from tlslint.model import ProbeResult


def _unreachable_probe(reason: str = "DNS lookup failed: getaddrinfo failed") -> ProbeResult:
    probe = ProbeResult(host="no-such-host.invalid", port=443, sni="no-such-host.invalid")
    probe.unreachable = reason
    probe.chain_kind = "unreachable"
    probe.errors.append(f"target unreachable: {reason}")
    return probe


def test_unreachable_yields_no_findings():
    report = audit_probe(_unreachable_probe())
    assert report.findings == [], "没有一次握手成功时，任何安全结论都是虚构的"


def test_unreachable_is_not_graded_a():
    report = audit_probe(_unreachable_probe())
    assert report.grade == "?"
    assert report.grade != "A"


def test_unreachable_exits_two():
    report = audit_probe(_unreachable_probe())
    assert _exit_code(report, "high") == 2
    # 即使显式关闭门禁，也不能把"没测成"报成 0
    assert _exit_code(report, "none") == 2


def test_unreachable_note_names_the_reason():
    report = audit_probe(_unreachable_probe("connection timed out after 5.0s"))
    joined = " ".join(report.notes)
    assert "unreachable" in joined
    assert "timed out" in joined


def test_probe_short_circuits_when_dns_fails():
    """DNS 失败必须在第一次连接后立刻返回，而不是再发 30 多次。"""
    from tlslint import probe as probe_module

    calls = {"n": 0}

    def fake_precheck(host, port, timeout):
        calls["n"] += 1
        return "DNS lookup failed: simulated"

    original = probe_module._tcp_precheck
    probe_module._tcp_precheck = fake_precheck
    try:
        result = probe_module.probe("no-such-host.invalid", 443, deep=True)
    finally:
        probe_module._tcp_precheck = original

    assert calls["n"] == 1
    assert result.unreachable
    assert result.protocols == []
    assert result.offers == []
