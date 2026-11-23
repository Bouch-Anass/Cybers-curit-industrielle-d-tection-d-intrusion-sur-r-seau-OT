from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Number = Annotated[float, Field(ge=0, le=1e12, allow_inf_nan=False)]
Count = Annotated[int, Field(ge=0, le=1_000_000_000_000, strict=True)]
Category = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duration: Number
    src_bytes: Count
    dst_bytes: Count
    missed_bytes: Count
    src_pkts: Count
    src_ip_bytes: Count
    dst_pkts: Count
    dst_ip_bytes: Count
    dst_port: Annotated[int, Field(ge=0, le=65535, strict=True)]
    proto: Category
    service: Category
    conn_state: Category


class InferenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flows: list[Flow] = Field(min_length=1, max_length=100)


class TrainRequest(BaseModel):
    dataset_id: str = Field(pattern=r"^[a-f0-9]{32}$")


class ReplayRequest(BaseModel):
    count: int = Field(default=100, ge=1, le=1000)
    rate: int = Field(default=10, ge=1, le=50)
    scenario: Literal["corpus", "ot", "ot_nominal"] = "corpus"
    # Custom mix for demos: when either is set, `count` is ignored and flows are drawn by label.
    normal: int | None = Field(default=None, ge=0, le=1000)
    attacks: int | None = Field(default=None, ge=0, le=1000)


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["new", "investigating", "confirmed", "false_positive", "closed"]
    comment: str = Field(min_length=3, max_length=1000)
    expected_version: int = Field(ge=1)
