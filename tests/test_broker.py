"""The planner agent through the verified fake of the Agent Broker: one session with a new chat for each message."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from pathlib import Path

import gustaw_agent_broker_client
import pytest
from gustaw_agent_broker_client import (ChatChoice, ConnectionListener, HttpBrokerClient, HttpSessionClient,
                                        ToolPolicy)
from gustaw_agent_broker_client.jsontypes import JsonObject
from gustaw_agent_broker_client.testing import PASSWORD, USERNAME, FakeBroker, make_tls_files

from gustaw_security_scanner.broker import CLIENT_ID, BrokerAsker
from gustaw_security_scanner.config import PlannerAgent, PlannerSettings
from gustaw_security_scanner.planner import PlanError

REPLY = '{"entries": []}'


def planner(broker: FakeBroker, timeout_seconds: int = 10) -> PlannerSettings:
    return PlannerSettings(url=broker.url, cert_file=str(broker.tls.cert), agent="claude", model="opus",
                           models=("claude:opus",), agents={"claude": PlannerAgent(tools=("WebSearch",), effort="high")},
                           effort="high", allow_tools=("WebSearch",), workspace="gustaw_security_scanner", batch=10,
                           timeout_seconds=timeout_seconds)


type OnCommand = Callable[[FakeBroker, str, JsonObject], None]


def reply(broker: FakeBroker, session_id: str, body: JsonObject) -> None:
    """The agent of the fake replies to the command."""
    broker.sessions[session_id]["state"] = "idle"
    broker.push(session_id=session_id, event="reply", body={
        "agent": "claude", "session": session_id, "command_id": body["id"], "message": REPLY, "language": "en"})


def run(tmp_path: Path, on_command: OnCommand | None, timeout_seconds: int = 10) -> tuple[str | PlanError, FakeBroker]:
    """Ask the planner once against the fake. Give the reply or the PlanError, and the fake."""
    async def scenario() -> tuple[str | PlanError, FakeBroker]:
        broker = FakeBroker(make_tls_files(tmp_path / "tls"))
        if on_command is not None:
            hook = on_command
            broker.on_command = lambda session_id, body: hook(broker, session_id, body)
        await broker.start()
        asker = BrokerAsker(settings=planner(broker=broker, timeout_seconds=timeout_seconds), username=USERNAME,
                            password=PASSWORD)
        try:
            # The asker runs its own event loop: it runs in a thread while the fake serves in this loop.
            return await asyncio.to_thread(asker.ask, "plan", "the candidates"), broker
        except PlanError as exc:
            return exc, broker
        finally:
            await broker.stop()
    return asyncio.run(scenario())


def calls(broker: FakeBroker) -> list[str]:
    """The method and the kind of each request after the creation of the session."""
    kinds = []
    for r in broker.requests:
        if r.path.endswith("/interrupt"):
            kinds.append("interrupt")
        elif r.method == "DELETE":
            kinds.append("delete " + r.path.split("/")[3])
    return kinds


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def test_each_message_is_a_session_of_the_client_user_with_a_new_chat_and_both_are_deleted(tmp_path: Path) -> None:
    result, broker = run(tmp_path=tmp_path, on_command=reply)
    assert result == REPLY
    creates = [r.body for r in broker.requests if r.method == "POST" and r.path == "/agents/claude/sessions"]
    assert creates == [{"client": CLIENT_ID, "user": CLIENT_ID, "workspace": "gustaw_security_scanner",
                        "model": "opus", "effort": "high", "force": True,
                        "tools": {"allow": ["WebSearch"], "deny": []}}]
    assert calls(broker) == ["delete sessions", "delete chats"]
    assert broker.sessions == {} and broker.chats == {}


def test_a_failed_session_deletion_keeps_the_reply_and_still_tries_the_chat(
        tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    def reply_then_fail(broker: FakeBroker, session_id: str, body: JsonObject) -> None:
        reply(broker, session_id, body)
        broker.fail_next = (503, "agent_unavailable")     # the deletion of the session fails

    caplog.set_level(logging.WARNING)
    result, broker = run(tmp_path=tmp_path, on_command=reply_then_fail)
    assert result == REPLY and calls(broker) == ["delete sessions", "delete chats"]
    (session_id,) = broker.sessions
    chat_id = str(broker.sessions[session_id]["chat"])
    lines = warnings(caplog)
    assert any("deletion of the session" in line and session_id in line for line in lines)
    assert any("deletion of the chat" in line and chat_id in line and session_id in line for line in lines)


def test_a_failed_chat_deletion_gives_a_warning(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    chats: list[str] = []

    def reply_and_lose_the_chat(broker: FakeBroker, session_id: str, body: JsonObject) -> None:
        reply(broker, session_id, body)
        chats.append(str(broker.sessions[session_id]["chat"]))
        del broker.chats[chats[0]]                          # the deletion of the chat gets 404

    caplog.set_level(logging.WARNING)
    result, broker = run(tmp_path=tmp_path, on_command=reply_and_lose_the_chat)
    assert result == REPLY and broker.sessions == {} and calls(broker) == ["delete sessions", "delete chats"]
    assert [line for line in warnings(caplog) if "deletion of the chat" in line and chats[0] in line]


def test_a_slow_cleanup_after_the_reply_keeps_the_reply_and_deletes_both(tmp_path: Path) -> None:
    def reply_then_slow(broker: FakeBroker, session_id: str, body: JsonObject) -> None:
        reply(broker, session_id, body)
        broker.delay = 0.7                                  # each later answer comes after the timeout

    result, broker = run(tmp_path=tmp_path, on_command=reply_then_slow, timeout_seconds=1)
    assert result == REPLY and calls(broker) == ["delete sessions", "delete chats"]
    assert broker.sessions == {} and broker.chats == {}


@pytest.mark.parametrize("interrupt_fails", [False, True])
def test_a_timeout_interrupts_the_command_then_deletes_both(
        tmp_path: Path, caplog: pytest.LogCaptureFixture, interrupt_fails: bool) -> None:
    def no_reply(broker: FakeBroker, session_id: str, body: JsonObject) -> None:
        if interrupt_fails:
            broker.fail_next = (503, "agent_unavailable")

    caplog.set_level(logging.WARNING)
    result, broker = run(tmp_path=tmp_path, on_command=no_reply, timeout_seconds=1)
    assert isinstance(result, PlanError) and "no reply in 1 s" in str(result)
    assert calls(broker) == ["interrupt", "delete sessions", "delete chats"]
    assert broker.sessions == {} and broker.chats == {}
    assert any("interrupt" in line for line in warnings(caplog)) == interrupt_fails


def test_a_session_without_a_chat_gives_a_warning(
        tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    class NoCreated(HttpBrokerClient):
        async def create_session(self, agent: str, user: str, chat: ChatChoice, *, tools: ToolPolicy | None = None,
                                 instructions: str | None = None,
                                 on_connection: ConnectionListener | None = None) -> HttpSessionClient:
            session = await super().create_session(agent=agent, user=user, chat=chat, tools=tools,
                                                   instructions=instructions, on_connection=on_connection)
            session.created = None
            return session

    # The scanner makes its broker client from the module of the client library.
    monkeypatch.setattr(gustaw_agent_broker_client, "HttpBrokerClient", NoCreated)
    caplog.set_level(logging.WARNING)
    result, broker = run(tmp_path=tmp_path, on_command=reply)
    assert result == REPLY and calls(broker) == ["delete sessions"] and len(broker.chats) == 1
    assert [line for line in warnings(caplog) if "gave no chat" in line]
