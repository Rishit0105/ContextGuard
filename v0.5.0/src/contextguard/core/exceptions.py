"""Public exception hierarchy for authorization and enforcement."""


class ContextGuardError(Exception):
    """Base for framework errors."""


class InvalidAuthorizationRequest(ContextGuardError):
    pass


class EvaluatorFailure(ContextGuardError):
    pass


class EnforcementError(ContextGuardError):
    pass
