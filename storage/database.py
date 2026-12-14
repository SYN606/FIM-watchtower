from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    create_engine,
    select,
)
from sqlalchemy.orm import (
    Mapped,
    declarative_base,
    mapped_column,
    relationship,
    sessionmaker,
)

from utils.config_loader import get_database_url, load_config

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
    timestamp: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    files = relationship("FileRecord",
                         back_populates="scan",
                         cascade="all, delete")

    registry_records = relationship("RegistryRecord",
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


class RegistryRecord(Base):
    __tablename__ = "registry_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    scan_id: Mapped[int] = mapped_column(Integer,
                                         ForeignKey("scans.id",
                                                    ondelete="CASCADE"),
                                         nullable=False)

    key: Mapped[str] = mapped_column(String, nullable=False)
    value_name: Mapped[str] = mapped_column(String, nullable=False)
    data: Mapped[str] = mapped_column(String, nullable=False)
    hash: Mapped[str] = mapped_column(String, nullable=False)

    scan = relationship("ScanRecord", back_populates="registry_records")


# Initialize DB


def init_db():
    Base.metadata.create_all(engine)


# Save New Scan (No Deletion)


def save_scan(
    files: dict[str, dict[str, Any]],
    registry: dict[str, dict[str, Any]] | None = None,
) -> int:
    """
    Saves a new scan snapshot (files and optional Windows registry snapshot).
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

        if registry:
            for key, val_dict in registry.items():
                for val_name, val_info in val_dict.items():
                    reg_record = RegistryRecord(
                        scan_id=new_scan.id,
                        key=key,
                        value_name=val_name,
                        data=str(val_info.get("data", "")),
                        hash=str(val_info.get("hash", "")),
                    )
                    session.add(reg_record)

        session.commit()
        return new_scan.id


# Get Latest Baseline


def get_latest_scan() -> dict[str, dict[str, Any]]:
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


def get_latest_registry_scan() -> dict[str, dict[str, Any]]:
    """
    Returns latest Windows registry scan snapshot as nested dictionary:
    { key: { value_name: { 'data': ..., 'hash': ... } } }
    """
    with SessionLocal() as session:
        latest_scan = session.execute(
            select(ScanRecord).order_by(
                ScanRecord.id.desc())).scalars().first()

        if not latest_scan or not latest_scan.registry_records:
            return {}

        reg_baseline: dict[str, dict[str, Any]] = {}
        for r in latest_scan.registry_records:
            if r.key not in reg_baseline:
                reg_baseline[r.key] = {}
            reg_baseline[r.key][r.value_name] = {
                "data": r.data,
                "hash": r.hash,
            }

        return reg_baseline


# Check If Any Scan Exists


def baseline_exists() -> bool:
    with SessionLocal() as session:
        count = session.query(ScanRecord).count()
        return count > 0
