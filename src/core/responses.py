from typing import Any

from pydantic import BaseModel, Field, model_validator


class ApiResponse[T](BaseModel):
  status: str = "success"
  code: int = 200
  message: str = "Success"
  data: T | dict[str, Any] = Field(default_factory=dict)

  @model_validator(mode="before")
  @classmethod
  def _set_envelope_fields(cls, value: Any) -> Any:
    if not isinstance(value, dict):
      return value
    result = dict(value)
    code = result.get("code", 200)
    result["status"] = "success" if code < 400 else "error"
    if result.get("data") is None:
      result["data"] = {}
    return result
