from datetime import datetime
from typing import Dict, Any

from sqlalchemy import (create_engine, String, Integer, Float, DateTime,
                        select, delete)
from sqlalchemy.orm import (declarative_base, sessionmaker, Mapped,
                            mapped_column)

# Database Setup

DATABASE_URL = "sqlite:///watchtower.db"

engine = create_engine(DATABASE_URL, echo=False)
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()

# Models

class FileRecord(Base):
    __tablename__ = "files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    path: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    hash: Mapped[str] = mapped_column(String, nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    mtime: Mapped[float] = mapped_column(Float, nullable=False)
    permissions: Mapped[str] = mapped_column(String, nullable=False)
    last_scan: Mapped[datetime] = mapped_column(DateTime, nullable=False)


# Initialize DB


def init_db():
    Base.metadata.create_all(engine)


# Save Baseline


def save_baseline(files: Dict[str, Dict[str, Any]]):
    """
    Replace existing baseline with new scan data.
    """
    with SessionLocal() as session:
        # Clear old baseline
        session.execute(delete(FileRecord))

        now = datetime.utcnow()

        for path, metadata in files.items():
            record = FileRecord(path=path,
                                hash=metadata["hash"],
                                size=metadata["size"],
                                mtime=metadata["mtime"],
                                permissions=metadata["permissions"],
                                last_scan=now)
            session.add(record)

        session.commit()


# Get Baseline


def get_baseline() -> Dict[str, Dict[str, Any]]:
    """
    Returns baseline as:
    {
        path: {
            hash,
            size,
            mtime,
            permissions
        }
    }
    """
    with SessionLocal() as session:
        result = session.execute(select(FileRecord)).scalars().all()

        baseline = {}

        for record in result:
            baseline[record.path] = {
                "hash": record.hash,
                "size": record.size,
                "mtime": record.mtime,
                "permissions": record.permissions
            }

        return baseline


# Check If Baseline Exists


def baseline_exists() -> bool:
    with SessionLocal() as session:
        count = session.query(FileRecord).count()
        return count > 0
