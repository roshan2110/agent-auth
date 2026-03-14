from fastapi import FastAPI
from sqlmodel import Session
from backend.database import engine, create_db
from backend.models import Agent, Activity
from backend.utils import generate_api_key

app = FastAPI()

create_db()

@app.post("/agents")
def create_agent(name: str, owner: str):
    api_key = generate_api_key()

    agent = Agent(
        name=name,
        owner=owner,
        api_key=api_key
    )

    with Session(engine) as session:
        session.add(agent)
        session.commit()
        session.refresh(agent)

    return {
        "agent_id": agent.agent_id,
        "api_key": api_key
    }

from fastapi import HTTPException
from sqlmodel import select

@app.post("/verify")
def verify_agent(api_key: str):

    with Session(engine) as session:
        statement = select(Agent).where(Agent.api_key == api_key)
        agent = session.exec(statement).first()

        if not agent:
            raise HTTPException(status_code=401, detail="Invalid agent")

        return {
            "valid": True,
            "agent_id": agent.agent_id,
            "name": agent.name
        }

@app.post("/log")
def log_activity(agent_id: str, action: str):

    activity = Activity(
        agent_id=agent_id,
        action=action
    )

    with Session(engine) as session:
        session.add(activity)
        session.commit()

    return {"status": "logged"}


@app.get("/")
def root():
    return {"message": "API is running"}
