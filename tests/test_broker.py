"""The planner agent through the verified fake of the Agent Broker: one session with a new chat for each message."""
from __future__ import annotations

import asyncio
from pathlib import Path

from gustaw_agent_broker_client.jsontypes import JsonObject
from gustaw_agent_broker_client.testing import PASSWORD, USERNAME, FakeBroker, make_tls_files

from gustaw_security_scanner.broker import CLIENT_ID, BrokerAsker
from gustaw_security_scanner.config import PlannerAgent, PlannerSettings

REPLY = '{"entries": []}'


def planner(broker: FakeBroker) -> PlannerSettings:
    return PlannerSettings(url=broker.url, cert_file=str(broker.tls.cert), agent="claude", model="opus",
                           models=("claude:opus",), agents={"claude": PlannerAgent(tools=("WebSearch",), effort="high")},
                           effort="high", allow_tools=("WebSearch",), workspace="gustaw_security_scanner", batch=10,
                           timeout_seconds=10)


def answer(broker: FakeBroker) -> None:
    """The agent of the fake replies to each command."""
    def reply(session_id: str, body: JsonObject) -> None:
        broker.sessions[session_id]["state"] = "idle"
        broker.push(session_id=session_id, event="reply", body={
            "agent": "claude", "session": session_id, "command_id": body["id"], "message": REPLY, "language": "en"})
    broker.on_command = reply


async def ask(broker: FakeBroker) -> str:
    asker = BrokerAsker(settings=planner(broker=broker), username=USERNAME, password=PASSWORD)
    # The asker runs its own event loop: it runs in a thread while the fake serves in this loop.
    return await asyncio.to_thread(asker.ask, "plan", "the candidates")


def test_each_message_is_a_session_of_the_client_user_with_a_new_chat_and_both_are_deleted(tmp_path: Path) -> None:
    async def scenario() -> tuple[str, FakeBroker]:
        broker = FakeBroker(make_tls_files(tmp_path / "tls"))
        answer(broker=broker)
        await broker.start()
        try:
            return await ask(broker=broker), broker
        finally:
            await broker.stop()

    reply, broker = asyncio.run(scenario())
    assert reply == REPLY
    creates = [r.body for r in broker.requests if r.method == "POST" and r.path == "/agents/claude/sessions"]
    assert creates == [{"client": CLIENT_ID, "user": CLIENT_ID, "workspace": "gustaw_security_scanner",
                        "model": "opus", "effort": "high", "force": True,
                        "tools": {"allow": ["WebSearch"], "deny": []}}]
    deletes = [r.path for r in broker.requests if r.method == "DELETE"]
    assert len(deletes) == 2 and deletes[0].startswith("/agents/claude/sessions/")
    assert deletes[1].startswith("/agents/claude/chats/")
    assert broker.sessions == {} and broker.chats == {}


def test_a_failed_cleanup_keeps_the_reply(tmp_path: Path) -> None:
    async def scenario() -> tuple[str, FakeBroker]:
        broker = FakeBroker(make_tls_files(tmp_path / "tls"))
        answer(broker=broker)
        reply = broker.on_command

        def reply_then_fail(session_id: str, body: JsonObject) -> None:
            if reply is not None:
                reply(session_id, body)
            broker.fail_next = (503, "agent_unavailable")     # the deletion of the session fails

        broker.on_command = reply_then_fail
        await broker.start()
        try:
            return await ask(broker=broker), broker
        finally:
            await broker.stop()

    reply, broker = asyncio.run(scenario())
    assert reply == REPLY
    assert len(broker.sessions) == 1 and len(broker.chats) == 1
    assert [r.method for r in broker.requests if r.method == "DELETE"] == ["DELETE"]
