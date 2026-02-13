from datetime import datetime
from typing import Dict, Any

from sqlalchemy import (
    create_engine,
    String,
    Integer,
    Float,
    DateTime,
    ForeignKey,
    select,
)
from sqlalchemy.orm import (
    declarative_base,
    sessionmaker,
    Mapped,
    mapped_column,
    relationship,
)

from utils.config_loader import load_config, get_database_url

# Database Setup (Dynamic URL)

config = load_config()
DATABASE_URL = get_database_url(config)

engine = create_engine(DATABASE_URL, echo=False, future=True)
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()

# Models


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime,
                                                default=datetime.utcnow,
                                                nullable=False)

    files = relationship("FileRecord",
                         back_populates="scan",
                         cascade="all, delete")


class FileRecord(Base):
    __tablename__ = "files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    scan_id: Mapped[int] = mapped_column(Integer,
                                         ForeignKey("scans.id",
                                                    ondelete="CASCADE"),
                                         nullable=False)

    path: Mapped[str] = mapped_column(String, nullable=False)
    hash: Mapped[str] = mapped_column(String, nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    mtime: Mapped[float] = mapped_column(Float, nullable=False)
    permissions: Mapped[str] = mapped_column(String, nullable=False)

    scan = relationship("ScanRecord", back_populates="files")


# Initialize DB


def init_db():
    Base.metadata.create_all(engine)


# Save New Scan (No Deletion)


def save_scan(files: Dict[str, Dict[str, Any]]) -> int:
    """
    Saves a new scan snapshot.
    Returns scan_id.
    """

    with SessionLocal() as session:
        new_scan = ScanRecord()
        session.add(new_scan)
        session.flush()  # Get scan ID before commit

        for path, metadata in files.items():
            record = FileRecord(
                scan_id=new_scan.id,
                path=path,
                hash=metadata["hash"],
                size=metadata["size"],
                mtime=metadata["mtime"],
                permissions=metadata["permissions"],
            )
            session.add(record)

        session.commit()
        return new_scan.id


# Get Latest Baseline


def get_latest_scan() -> Dict[str, Dict[str, Any]]:
    """
    Returns latest scan snapshot as dictionary.
    """

    with SessionLocal() as session:
        latest_scan = session.execute(
            select(ScanRecord).order_by(
                ScanRecord.id.desc())).scalars().first()

        if not latest_scan:
            return {}

        baseline = {}

        for record in latest_scan.files:
            baseline[record.path] = {
                "hash": record.hash,
                "size": record.size,
                "mtime": record.mtime,
                "permissions": record.permissions,
            }

        return baseline


# Check If Any Scan Exists


def baseline_exists() -> bool:
    with SessionLocal() as session:
        count = session.query(ScanRecord).count()
        return count > 0
