"""The planner agent through the Agent Broker: one session with a new chat for each message, a fixed model and tools.

The user of the session is the client ID. The session has only the tools of the configuration, e.g. web search and
web fetch. The session and its chat are deleted after the reply.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid

import gustav_agent_broker_client as abc_

from .config import PlannerSettings
from .planner import Asker, PlanError

log = logging.getLogger(__name__)

CLIENT_ID = "gustav_security_scanner"
USER = CLIENT_ID      # the user of each session at the Agent Broker


class BrokerAsker(Asker):
    def __init__(self, settings: PlannerSettings, username: str, password: str) -> None:
        self._settings = settings
        self._username = username
        self._password = password

    def ask(self, title: str, text: str) -> str:
        try:
            return asyncio.run(self._ask(text=text))
        except abc_.BrokerError as exc:
            raise PlanError(f"broker: {exc}") from None

    async def _ask(self, text: str) -> str:
        """Create the session, wait for the reply until the timeout, then clean up outside the timeout."""
        s = self._settings
        loop = asyncio.get_running_loop()
        deadline = loop.time() + s.timeout_seconds
        tools = abc_.ToolPolicy(allow=s.allow_tools, deny=())
        async with abc_.HttpBrokerClient(url=s.url, username=self._username, password=self._password,
                                         client_id=CLIENT_ID) as broker:
            chat = abc_.NewChat(workspace=s.workspace, model=s.model, effort=s.effort, force=True)
            try:
                session = await asyncio.wait_for(
                    broker.create_session(agent=s.agent, user=USER, chat=chat, tools=tools), s.timeout_seconds)
            except TimeoutError:
                raise PlanError(f"no reply in {s.timeout_seconds} s") from None
            chat_id = session.created.chat.id if session.created is not None else None
            timed_out = False
            try:
                return await asyncio.wait_for(_reply(session, text), max(deadline - loop.time(), 0))
            except TimeoutError:
                timed_out = True
                raise PlanError(f"no reply in {s.timeout_seconds} s") from None
            finally:
                await _cleanup(broker=broker, agent=s.agent, session=session, chat_id=chat_id, interrupt=timed_out)


async def _cleanup(broker: abc_.BrokerClient, agent: str, session: abc_.SessionClient, chat_id: str | None,
                   interrupt: bool) -> None:
    """Stop a command that still runs, then delete the session and its chat. Try each step; log each failure."""
    session_id = session.session_id
    if interrupt:
        try:
            await session.interrupt()
        except abc_.BrokerError as exc:
            log.warning("planner: the interrupt of the session %s failed: %s", session_id, exc)
    await session.close()
    try:
        await broker.delete_session(agent=agent, session_id=session_id)
    except abc_.BrokerError as exc:
        log.warning("planner: the deletion of the session %s failed: %s", session_id, exc)
    # The deletion of a session keeps its chat.
    if chat_id is None:
        log.warning("planner: the session %s gave no chat; no chat is deleted", session_id)
        return
    try:
        await broker.delete_chat(agent=agent, chat_id=chat_id)
    except abc_.BrokerError as exc:
        log.warning("planner: the deletion of the chat %s of the session %s failed: %s", chat_id, session_id, exc)


async def _reply(session: abc_.SessionClient, text: str) -> str:
    """Send the text as one command and give its reply. Read the stream before the command is sent."""
    command_id = str(uuid.uuid4())
    events: asyncio.Queue[abc_.SessionEvent | abc_.InvalidEvent] = asyncio.Queue()
    ready = asyncio.Event()

    async def read() -> None:
        async for event in session.events():
            if isinstance(event, abc_.StateEvent):
                ready.set()
            await events.put(event)

    reader = asyncio.create_task(read())
    try:
        await ready.wait()
        await session.send_command(command_id=command_id, text=text)
        while True:
            event = await events.get()
            if isinstance(event, abc_.ReplyEvent) and event.command_id == command_id:
                return event.message
            if isinstance(event, abc_.NoticeEvent) and event.command_id == command_id:
                raise PlanError(f"{event.kind.value}: {event.text[:300]}")
            if isinstance(event, abc_.StatusEvent):
                log.debug("planner: %s", event.text)
    finally:
        reader.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await reader
