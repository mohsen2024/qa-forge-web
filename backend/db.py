import os
from datetime import datetime
from typing import Optional, List
from sqlmodel import Field, Session, SQLModel, create_engine, select
from sqlalchemy import event

# BUG-018 FIX: Read from the configurable settings object, not a hardcoded constant.
# This respects the QAF_DATABASE_URL environment variable at runtime.
from backend.core.config import settings as _cfg
DATABASE_URL = _cfg.database_url

is_sqlite = DATABASE_URL.startswith("sqlite")
connect_args = {"check_same_thread": False} if is_sqlite else {}

engine = create_engine(DATABASE_URL, echo=False, connect_args=connect_args)

if is_sqlite:
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


class Job(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    tool: str
    status: str = "pending"   # pending | running | done | error
    input_file: Optional[str] = None
    output_file: Optional[str] = None
    result_json: Optional[str] = None
    error_message: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    duration_seconds: Optional[float] = None
    raw_response: Optional[str] = None
    finished_at: Optional[str] = None


class AsyncTask(SQLModel, table=True):
    """Persistent store for background async tasks (expert_audit, log_anomaly)."""
    id: str = Field(primary_key=True)          # UUID string
    tool: str                                   # "expert_audit" | "log_anomaly"
    status: str = "RUNNING"                    # RUNNING | COMPLETED | FAILED
    progress: int = 0                          # 0–100
    step_label: str = "Queued..."
    result_json: Optional[str] = None          # JSON-encoded results on COMPLETED
    error: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())

class SystemSettings(SQLModel, table=True):
    id: int = Field(default=1, primary_key=True)
    llm_provider: str = "ollama"
    llm_model: str = "mistral:7b"
    llm_base_url: str = "http://localhost:11434"
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None

def init_db():
    SQLModel.metadata.create_all(engine)


def create_job(tool: str, input_file: Optional[str] = None) -> Job:
    with Session(engine) as session:
        job = Job(tool=tool, status="running", input_file=input_file)
        session.add(job)
        session.commit()
        session.refresh(job)
        return job


def update_job(
    job_id: int,
    status: str,
    result_json: Optional[str] = None,
    output_file: Optional[str] = None,
    error_message: Optional[str] = None,
    duration: Optional[float] = None,
    raw_response: Optional[str] = None,
):
    with Session(engine) as session:
        job = session.get(Job, job_id)
        if job:
            job.status = status
            if result_json is not None:
                job.result_json = result_json
            if output_file is not None:
                job.output_file = output_file
            if error_message is not None:
                job.error_message = error_message
            job.finished_at = datetime.utcnow().isoformat()
            if duration is not None:
                job.duration_seconds = duration
            if raw_response is not None:
                job.raw_response = raw_response
            session.add(job)
            session.commit()


def get_jobs(limit: int = 50) -> List[Job]:
    with Session(engine) as session:
        statement = select(Job).order_by(Job.id.desc()).limit(limit)  # type: ignore
        return session.exec(statement).all()


def get_job(job_id: int) -> Optional[Job]:
    with Session(engine) as session:
        return session.get(Job, job_id)


def delete_job(job_id: int) -> bool:
    with Session(engine) as session:
        job = session.get(Job, job_id)
        if job:
            session.delete(job)
            session.commit()
            return True
        return False


def upsert_task(task_id: str, tool: str, **kwargs) -> None:
    """Create or update an AsyncTask record."""
    with Session(engine) as session:
        task = session.get(AsyncTask, task_id)
        if task is None:
            task = AsyncTask(id=task_id, tool=tool)
        for k, v in kwargs.items():
            setattr(task, k, v)
        task.updated_at = datetime.utcnow().isoformat()
        session.add(task)
        session.commit()


def get_task(task_id: str) -> Optional["AsyncTask"]:
    """Retrieve an AsyncTask by ID."""
    with Session(engine) as session:
        return session.get(AsyncTask, task_id)


def delete_stale_tasks(tool: str, older_than_seconds: int = 3600) -> int:
    """Delete COMPLETED/FAILED tasks older than the TTL. Returns count deleted."""
    from datetime import timezone
    cutoff = datetime.now(timezone.utc).timestamp() - older_than_seconds
    deleted = 0
    with Session(engine) as session:
        stmt = select(AsyncTask).where(
            AsyncTask.tool == tool,
            AsyncTask.status.in_(["COMPLETED", "FAILED"]),
        )
        for task in session.exec(stmt).all():
            try:
                task_time = datetime.fromisoformat(task.updated_at).timestamp()
                if task_time < cutoff:
                    session.delete(task)
                    deleted += 1
            except Exception:
                pass
        session.commit()
    return deleted
