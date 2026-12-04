FROM vulture-agent-base:latest
COPY cbom/ /app/cbom/
RUN pip install --no-cache-dir /app/cbom
EXPOSE 28012
CMD ["sh", "-c", "uvicorn cbom_agent.main:app --host 0.0.0.0 --port ${VULTURE_AGENT_PORT:-28012}"]
