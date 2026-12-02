"""Application-level errors mapped to HTTP responses by the API's central exception handler."""


class AppError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ValidationFailed(AppError):
    status_code = 422
    code = "validation_failed"


class AuthError(AppError):
    status_code = 401
    code = "unauthorized"


class ForbiddenError(AppError):
    status_code = 403
    code = "forbidden"


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"


class ConflictError(AppError):
    status_code = 409
    code = "conflict"


class RateLimited(AppError):
    status_code = 429
    code = "rate_limited"


class ServiceUnavailable(AppError):
    status_code = 503
    code = "service_unavailable"


def public_error(exc: BaseException) -> str:
    """Error text that is safe to show tenants (reports, UI, API bodies).

    Messages we author (AppError, typed tool errors) pass through. Anything else (driver, network,
    library exceptions) is reduced to its type: those messages can carry hostnames, SQL, or other
    infrastructure detail. The full exception still goes to the server log.
    """
    from nexus.tools.registry import ToolError

    if isinstance(exc, AppError):
        return exc.message
    if isinstance(exc, ToolError):
        return str(exc)
    return f"internal error ({type(exc).__name__})"
