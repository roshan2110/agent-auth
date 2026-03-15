from sqlmodel import Session, select

from backend.database import engine
from backend.models import Agent, ApiCredential
from backend.security import generate_api_key_hash
from backend.utils import api_key_prefix

PLACEHOLDER_VALUES = {"__hashed__", "__migrated__", "", None}


def run_migration() -> None:
    created_credentials = 0
    scrubbed_agents = 0

    with Session(engine) as session:
        agents = session.exec(select(Agent)).all()
        for agent in agents:
            existing_credential = session.exec(
                select(ApiCredential).where(ApiCredential.agent_id == agent.agent_id)
            ).first()

            key_value = agent.api_key
            is_placeholder = key_value in PLACEHOLDER_VALUES

            if not existing_credential and not is_placeholder:
                session.add(
                    ApiCredential(
                        agent_id=agent.agent_id,
                        key_prefix=api_key_prefix(key_value),
                        key_hash=generate_api_key_hash(key_value),
                        revoked=False,
                    )
                )
                created_credentials += 1

            if not is_placeholder:
                agent.api_key = "__migrated__"
                session.add(agent)
                scrubbed_agents += 1

        session.commit()

    print(f"Created credentials: {created_credentials}")
    print(f"Scrubbed legacy api_key fields: {scrubbed_agents}")


if __name__ == "__main__":
    run_migration()
