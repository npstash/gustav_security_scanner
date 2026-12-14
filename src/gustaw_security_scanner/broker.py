"""The planner agent through the Agent Broker: one session with a new chat for each message, a fixed model and tools.

The user of the session is the client ID. The session has only the tools of the configuration, e.g. web search and
web fetch. The session and its chat are deleted after the reply.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid

import gustaw_agent_broker_client as abc_

from .config import PlannerSettings
from .planner import Asker, PlanError

log = logging.getLogger(__name__)

CLIENT_ID = "gustaw_security_scanner"
USER = CLIENT_ID      # the user of each session at the Agent Broker


class BrokerAsker(Asker):
    def __init__(self, settings: PlannerSettings, username: str, password: str) -> None:
        self._settings = settings
        self._username = username
        self._password = password

    def ask(self, title: str, text: str) -> str:
        try:
            return asyncio.run(asyncio.wait_for(self._ask(text), self._settings.timeout_seconds))
        except TimeoutError:
            raise PlanError(f"no reply in {self._settings.timeout_seconds} s") from None
        except abc_.BrokerError as exc:
            raise PlanError(f"broker: {exc}") from None

    async def _ask(self, text: str) -> str:
        s = self._settings
        tools = abc_.ToolPolicy(allow=s.allow_tools, deny=())
        async with abc_.HttpBrokerClient(s.url, self._username, self._password, CLIENT_ID,
                                         cert_file=s.cert_file) as broker:
            chat = abc_.NewChat(workspace=s.workspace, model=s.model, effort=s.effort, force=True)
            session = await broker.create_session(s.agent, USER, chat, tools=tools)
            chat_id = session.created.chat.id if session.created is not None else None
            try:
                return await _reply(session, text)
            finally:
                with contextlib.suppress(abc_.BrokerError):
                    await session.close()
                    await broker.delete_session(s.agent, session.session_id)
                    # The deletion of a session keeps its chat.
                    if chat_id is not None:
                        await broker.delete_chat(s.agent, chat_id)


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
        await session.send_command(command_id, text)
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
