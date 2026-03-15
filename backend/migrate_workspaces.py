from sqlmodel import Session, select

from backend.database import engine
from backend.models import ActivityLog, Agent, ApiCredential, PermissionGrant, Workspace, WorkspaceMember


def _workspace_for_owner(session: Session, owner_email: str) -> Workspace:
    normalized = owner_email.strip().lower()
    workspace = session.exec(select(Workspace).where(Workspace.owner_email == normalized)).first()
    if workspace:
        return workspace

    workspace = Workspace(name=f"{normalized.split('@')[0]}-workspace", owner_email=normalized)
    session.add(workspace)
    session.commit()
    session.refresh(workspace)
    session.add(WorkspaceMember(workspace_id=workspace.workspace_id, user_email=normalized, role="super_admin"))
    session.commit()
    return workspace


def run_migration() -> None:
    updated_agents = 0
    updated_permissions = 0
    updated_credentials = 0
    updated_logs = 0

    with Session(engine) as session:
        agents = session.exec(select(Agent)).all()
        for agent in agents:
            workspace = _workspace_for_owner(session, agent.owner)
            if not agent.workspace_id:
                agent.workspace_id = workspace.workspace_id
                session.add(agent)
                updated_agents += 1

            permission_rows = session.exec(select(PermissionGrant).where(PermissionGrant.agent_id == agent.agent_id)).all()
            for row in permission_rows:
                if not row.workspace_id:
                    row.workspace_id = workspace.workspace_id
                    session.add(row)
                    updated_permissions += 1

            credential_rows = session.exec(select(ApiCredential).where(ApiCredential.agent_id == agent.agent_id)).all()
            for row in credential_rows:
                if not row.workspace_id:
                    row.workspace_id = workspace.workspace_id
                    session.add(row)
                    updated_credentials += 1

            log_rows = session.exec(select(ActivityLog).where(ActivityLog.agent_id == agent.agent_id)).all()
            for row in log_rows:
                if not row.workspace_id:
                    row.workspace_id = workspace.workspace_id
                    session.add(row)
                    updated_logs += 1

        session.commit()

    print(f"Updated agent rows: {updated_agents}")
    print(f"Updated permission rows: {updated_permissions}")
    print(f"Updated credential rows: {updated_credentials}")
    print(f"Updated activity rows: {updated_logs}")


if __name__ == "__main__":
    run_migration()
