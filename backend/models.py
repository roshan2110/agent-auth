from sqlmodel import SQLModel, Field
from typing import Optional
import uuid

class Agent(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    owner: str
    api_key: str

class Activity(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: str
    action: str