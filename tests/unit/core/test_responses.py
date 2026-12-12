import json

from src.core.errors import _error_response
from src.core.responses import ApiResponse


def test_success_uses_common_envelope_and_http_code():
  response = ApiResponse[dict[str, str]](code=201, data={"id": "123"})

  assert response.model_dump() == {
    "status": "success",
    "code": 201,
    "message": "Success",
    "data": {"id": "123"},
  }


def test_empty_success_data_defaults_to_empty_object():
  response = ApiResponse[dict[str, str]](data=None)

  assert response.model_dump() == {
    "status": "success",
    "code": 200,
    "message": "Success",
    "data": {},
  }


def test_http_error_uses_same_envelope():
  response = _error_response(
    422,
    "Invalid request",
    data={"details": [{"field": "email", "message": "invalid"}]},
  )

  assert json.loads(response.body) == {
    "status": "error",
    "code": 422,
    "message": "Invalid request",
    "data": {"details": [{"field": "email", "message": "invalid"}]},
  }
