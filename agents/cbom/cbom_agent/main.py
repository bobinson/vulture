"""CBOM agent FastAPI application."""

from cbom_agent.agent import run_audit
from cbom_agent.config import AGENT_INFO
from shared.transport.sse_app import create_sse_app

app = create_sse_app(
    agent_name="cbom",
    agent_info=AGENT_INFO,
    run_handler=run_audit,
)
