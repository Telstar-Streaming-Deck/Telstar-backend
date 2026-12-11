import logging

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

logger = logging.getLogger(__name__)

_STATUS_ERROR_CODES: dict[int, str] = {
    status.HTTP_400_BAD_REQUEST: "BAD_REQUEST",
    status.HTTP_401_UNAUTHORIZED: "UNAUTHORIZED",
    status.HTTP_403_FORBIDDEN: "FORBIDDEN",
    status.HTTP_404_NOT_FOUND: "NOT_FOUND",
    status.HTTP_409_CONFLICT: "CONFLICT",
    status.HTTP_422_UNPROCESSABLE_CONTENT: "VALIDATION_ERROR",
    status.HTTP_429_TOO_MANY_REQUESTS: "RATE_LIMITED",
    status.HTTP_503_SERVICE_UNAVAILABLE: "SERVICE_UNAVAILABLE",
}


class ErrorDetail(BaseModel):
    """Structured error payload inside ErrorResponse."""

    code: str
    details: str


class SuccessResponse[T](BaseModel):
    """Standard API success envelope."""

    success: bool = True
    message: str
    data: T | None = None


class ErrorResponse(BaseModel):
    """Standard API error envelope."""

    success: bool = False
    message: str
    data: None = None
    error: ErrorDetail


class AppError(Exception):
    """Domain/application error rendered in the standard ErrorResponse envelope."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        message: str,
        details: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or message
        self.headers = headers


def success_response[T](
    message: str,
    data: T | None = None,
) -> SuccessResponse[T]:
    """Construct a standard SuccessResponse."""
    return SuccessResponse(success=True, message=message, data=data)


def error_json_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Construct a JSONResponse using the standard ErrorResponse envelope."""
    body = ErrorResponse(
        success=False,
        message=message,
        data=None,
        error=ErrorDetail(code=code, details=details),
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(),
        headers=headers,
    )


def _format_validation_errors(exc: RequestValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(segment) for segment in err.get("loc", ()))
        msg = err.get("msg", "Invalid value")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts) if parts else "Request validation failed."


def register_exception_handlers(app: FastAPI) -> None:
    """Register global exception handlers producing the standard ErrorResponse format."""

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return error_json_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            headers=exc.headers,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
        detail_text = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        code = _STATUS_ERROR_CODES.get(exc.status_code, f"HTTP_{exc.status_code}")
        return error_json_response(
            status_code=exc.status_code,
            code=code,
            message=detail_text,
            details=detail_text,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        details = _format_validation_errors(exc)
        return error_json_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            message="Invalid request payload.",
            details=details,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception: %s", exc)
        return error_json_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected error occurred.",
            details="Internal server error.",
        )
