from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


ChallengeMethod = Literal["dns_txt", "http"]
ChallengeStatus = Literal[
    "pending",
    "verified",
    "failed",
    "expired",
    "cancelled",
]


class ChallengeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: ChallengeMethod


class DnsChallengeInstructions(BaseModel):
    record_name: str
    txt_value: str


class HttpChallengeInstructions(BaseModel):
    verification_url: str
    token: str


class DnsChallengeCreationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    method: Literal["dns_txt"]
    status: Literal["pending"]
    created_at: datetime
    expires_at: datetime
    instructions: DnsChallengeInstructions


class HttpChallengeCreationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    method: Literal["http"]
    status: Literal["pending"]
    created_at: datetime
    expires_at: datetime
    instructions: HttpChallengeInstructions


ChallengeCreationResponse = DnsChallengeCreationResponse | HttpChallengeCreationResponse


class ChallengeStatusResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    method: ChallengeMethod
    status: ChallengeStatus
    attempt_count: int
    expires_at: datetime
    verified_at: datetime | None
    created_at: datetime


class ChallengeCancellationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    method: ChallengeMethod
    status: Literal["cancelled", "expired"]
    attempt_count: int
    expires_at: datetime
    verified_at: datetime | None
    created_at: datetime
