from fastapi import APIRouter, BackgroundTasks, Request, Response, status

from src.api.auth.schemas import (
  ChangePasswordRequest,
  ForgotPasswordRequest,
  LoginRequest,
  LogoutAllResponse,
  MessageResponse,
  RefreshRequest,
  RegisterRequest,
  ResetPasswordRequest,
  SessionResponse,
  TokenResponse,
  UserResponse,
)
from src.core.auth_limits import (
  FORGOT_IP,
  LOGIN_EMAIL,
  LOGIN_IP,
  LOGIN_IP_EMAIL,
  REGISTER_EMAIL,
  REGISTER_IP,
  RESET_IP,
)
from src.core.client_ip import ip_bucket
from src.core.responses import ApiResponse
from src.dependencies.auth import CurrentIdentity
from src.dependencies.rate_limit import ClientIP, RateLimiters
from src.dependencies.services import AuthActions, PasswordResetActions
from src.operations.auth.AuthOperation import normalize_email

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
  "/register",
  response_model=ApiResponse[UserResponse],
  status_code=status.HTTP_201_CREATED,
)
async def register(
  body: RegisterRequest,
  action: AuthActions,
  limiter: RateLimiters,
  ip: ClientIP,
) -> ApiResponse[UserResponse]:
  await limiter.enforce(REGISTER_IP, ip_bucket(ip))
  await limiter.enforce(REGISTER_EMAIL, body.email)  # already normalized by the schema
  user = await action.register(body.email, body.password)
  return ApiResponse(code=status.HTTP_201_CREATED, data=UserResponse.model_validate(user))


@router.post("/login", response_model=ApiResponse[TokenResponse])
async def login(
  body: LoginRequest,
  request: Request,
  response: Response,
  action: AuthActions,
  limiter: RateLimiters,
  ip: ClientIP,
) -> ApiResponse[TokenResponse]:
  bucket, email = ip_bucket(ip), normalize_email(body.email)
  await limiter.enforce(LOGIN_IP, bucket)
  await limiter.enforce(LOGIN_IP_EMAIL, bucket, email)
  await limiter.enforce(LOGIN_EMAIL, email)

  result = await action.login(
    body.email,
    body.password,
    device_name=body.device_name,
    ip_address=ip,  # trusted-proxy aware; request.client.host is the proxy behind a load balancer
    user_agent=request.headers.get("user-agent"),
  )
  response.headers["Cache-Control"] = "no-store"
  return ApiResponse(
    data=TokenResponse(
      access_token=result.access_token,
      refresh_token=result.refresh_token,
      expires_in=result.expires_in,
      user=UserResponse.model_validate(result.user),
    )
  )


@router.get("/me", response_model=ApiResponse[UserResponse])
async def me(identity: CurrentIdentity, response: Response) -> ApiResponse[UserResponse]:
  response.headers["Cache-Control"] = "no-store"
  return ApiResponse(data=UserResponse.model_validate(identity.user))


@router.post("/logout", response_model=ApiResponse[dict[str, str]])
async def logout(identity: CurrentIdentity, action: AuthActions) -> ApiResponse[dict[str, str]]:
  await action.logout(user_id=identity.user.id, session_id=identity.session_id)
  return ApiResponse(message="logout successfully")


@router.post("/logout-all", response_model=ApiResponse[LogoutAllResponse])
async def logout_all(
  identity: CurrentIdentity,
  action: AuthActions,
  keep_current: bool = False,
) -> ApiResponse[LogoutAllResponse]:
  count = await action.logout_all(
    user_id=identity.user.id,
    keep_session_id=identity.session_id if keep_current else None,
  )
  return ApiResponse(data=LogoutAllResponse(revoked=count))


@router.get("/sessions", response_model=ApiResponse[list[SessionResponse]])
async def list_sessions(
  identity: CurrentIdentity,
  action: AuthActions,
  response: Response,
) -> ApiResponse[list[SessionResponse]]:
  sessions = await action.list_sessions(
    user_id=identity.user.id, current_session_id=identity.session_id
  )
  response.headers["Cache-Control"] = "no-store"
  return ApiResponse(data=[SessionResponse.model_validate(s) for s in sessions])


@router.delete("/sessions/{session_id}", response_model=ApiResponse[dict[str, str]])
async def revoke_session(
  session_id: int, identity: CurrentIdentity, action: AuthActions
) -> ApiResponse[dict[str, str]]:
  await action.revoke_session(user_id=identity.user.id, session_id=session_id)
  return ApiResponse(message="Session revoked successfully")


@router.post("/refresh", response_model=ApiResponse[TokenResponse])
async def refresh(
  body: RefreshRequest, response: Response, action: AuthActions
) -> ApiResponse[TokenResponse]:
  result = await action.refresh(body.refresh_token)
  response.headers["Cache-Control"] = "no-store"
  return ApiResponse(
    data=TokenResponse(
      access_token=result.access_token,
      refresh_token=result.refresh_token,
      expires_in=result.expires_in,
      user=UserResponse.model_validate(result.user),
    )
  )


@router.post("/change-password", response_model=ApiResponse[TokenResponse])
async def change_password(
  body: ChangePasswordRequest,
  identity: CurrentIdentity,
  response: Response,
  action: AuthActions,
) -> ApiResponse[TokenResponse]:
  result = await action.change_password(
    user_id=identity.user.id,
    session_id=identity.session_id,
    current_password=body.current_password,
    new_password=body.new_password,
  )
  response.headers["Cache-Control"] = "no-store"
  return ApiResponse(
    data=TokenResponse(
      access_token=result.access_token,
      refresh_token=result.refresh_token,
      expires_in=result.expires_in,
      user=UserResponse.model_validate(result.user),
    )
  )


@router.post(
  "/forgot-password",
  response_model=ApiResponse[MessageResponse],
  status_code=status.HTTP_202_ACCEPTED,
)
async def forgot_password(
  body: ForgotPasswordRequest,
  background: BackgroundTasks,
  action: PasswordResetActions,
  limiter: RateLimiters,
  ip: ClientIP,
) -> ApiResponse[MessageResponse]:
  # Per-IP only here: a 429 keyed on the email would reveal whether the account exists.
  # The per-email throttle lives in PasswordResetAction.forgot_password and is silent.
  await limiter.enforce(FORGOT_IP, ip_bucket(ip))
  # the work runs after the response is sent, so timing can't reveal whether the email exists
  background.add_task(action.forgot_password, body.email)
  return ApiResponse(
    code=status.HTTP_202_ACCEPTED,
    data=MessageResponse(message="If an account exists for that email, a reset link was sent."),
  )


@router.post("/reset-password", response_model=ApiResponse[dict[str, str]])
async def reset_password(
  body: ResetPasswordRequest,
  action: PasswordResetActions,
  limiter: RateLimiters,
  ip: ClientIP,
) -> ApiResponse[dict[str, str]]:
  await limiter.enforce(RESET_IP, ip_bucket(ip))
  await action.reset_password(body.token, body.new_password)
  return ApiResponse(message="Password reset successfully")