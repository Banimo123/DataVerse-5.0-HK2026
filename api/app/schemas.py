
from datetime import datetime, timedelta
import re
from typing import Literal
from uuid import UUID


def parse_date(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value
    ):
        raise ValueError("Date RFC 3339 attendue")
    return datetime.fromisoformat(value.upper())

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


class Event(BaseModel):
    """Un événement de journalisation conforme au contrat officiel."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    log_id: UUID
    timestamp: datetime
    source_type: Literal["http", "ssh", "db"]
    source_node: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=2, max_length=45)
    dst_ip: str = Field(min_length=2, max_length=45)
    subject_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=512)
    status: int = Field(ge=0, le=599)
    free_text: str = Field(max_length=4096)
    event_type: Literal[
        "normal",
        "ddos",
        "brute_force",
        "sqli",
        "secret_leak",
    ]

    @field_validator("log_id", mode="before")
    @classmethod
    def parse_log_id(cls, value):
        if isinstance(value, str):
            parsed = UUID(value)
            if str(parsed) != value.lower():
                raise ValueError("UUID non canonique")
            return parsed
        return value

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_timestamp(cls, value):
        return parse_date(value)

    @field_validator("timestamp")
    @classmethod
    def require_timestamp_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "timestamp doit contenir un fuseau horaire"
            )
        return value


class Batch(BaseModel):
    """Une enveloppe de lot signée conforme au contrat officiel."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    batch_id: UUID
    created_at: datetime
    source_module: str = Field(min_length=1, max_length=64)

    public_key: str = Field(
        min_length=80,
        max_length=1024,
        pattern=r"^[A-Za-z0-9+/]+={0,2}$",
    )

    payload_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$"
    )

    signature: str = Field(
        min_length=80,
        max_length=256,
        pattern=r"^[A-Za-z0-9+/]+={0,2}$",
    )

    pow_challenge: str = Field(
        min_length=8,
        max_length=128
    )

    pow_nonce: int = Field(ge=0)
    pow_difficulty: Literal[6, 8]

    logs: list[Event] = Field(
        min_length=1,
        max_length=500
    )

    @field_validator("batch_id", mode="before")
    @classmethod
    def parse_batch_id(cls, value):
        if isinstance(value, str):
            if str(UUID(value)) != value.lower():
                raise ValueError("UUID non canonique")
            return UUID(value)
        return value

    @field_validator("created_at", mode="before")
    @classmethod
    def parse_created_at(cls, value):
        date = parse_date(value)
        if date.utcoffset() != timedelta(0):
            raise ValueError("UTC requis")
        return date

    @field_validator("created_at")
    @classmethod
    def require_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "created_at doit contenir un fuseau horaire"
            )
        return value
