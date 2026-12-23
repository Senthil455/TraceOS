from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .core.security import token_matches
from .database import get_db
from .services.audit import audit

bearer = HTTPBearer(auto_error=False)


def require_admin(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer" or not token_matches(credentials.credentials):
        client = request.client.host if request.client else "unknown"
        audit(db, "auth.failed", actor="anonymous", resource=request.url.path, status="denied", ip_address=client)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid administrator bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "admin"
