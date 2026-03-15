from sqlmodel import SQLModel, create_engine

from backend.config import settings

database_url = settings.database_url
connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=True)


def create_db() -> None:
    SQLModel.metadata.create_all(engine)
