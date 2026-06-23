"""
Login (JWT + cookie), create-user (admin), login audit and lockout.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from edge.auth.auth import (
    create_access_token,
    get_auth_config,
    get_current_user,
    hash_password,
    require_admin,
    verify_password,
)
from edge.auth.config import AuthConfig
from edge.auth.database import get_db
from edge.auth.models import LoginLog, User
from edge.auth.schemas import Token, UserCreate, UserResponse

router = APIRouter(prefix="/auth", tags=["auth"])


def _login_html(error: str = "") -> str:
    err_block = f'<div class="error-msg">{error}</div>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberDragon Edge - Login</title>
<link rel="icon" href="/static/favicon.ico?v=2" type="image/x-icon">
<link rel="icon" href="/static/favicon-96x96.png?v=2" type="image/png" sizes="96x96">
<link rel="icon" href="/static/favicon-64x64.png?v=2" type="image/png" sizes="64x64">
<link rel="apple-touch-icon" href="/static/favicon-96x96.png?v=2" sizes="96x96">
<style>
:root {{
    --bg-primary: #0d1117;
    --bg-secondary: #161b22;
    --bg-card: #1c2333;
    --border: #30363d;
    --text-primary: #e6edf3;
    --text-secondary: #8b949e;
    --accent-green: #00ff41;
    --accent-cyan: #00d4ff;
    --accent-red: #ff3333;
    --font-mono: 'Courier New', 'Lucida Console', monospace;
}}
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: var(--font-mono);
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
}}
.login-wrapper {{
    width: 100%;
    max-width: 480px;
    padding: 20px;
}}
.logo {{
    text-align: center;
    margin-bottom: 6px;
}}
.logo h1 {{
    font-size: 28px;
    letter-spacing: 3px;
    color: var(--accent-green);
    margin-top: -88px !important;
}}
.logo h1 span {{ color: var(--accent-cyan); }}
.logo .subtitle {{
    font-size: 11px;
    color: var(--text-secondary);
    letter-spacing: 2px;
    margin-top: 6px;
    text-transform: uppercase;
}}
.login-card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 32px 28px;
    margin-top: 30px !important; 
}}
.login-card h2 {{
    color: var(--accent-cyan);
    font-size: 13px;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-bottom: 24px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
}}
.field {{
    margin-bottom: 18px;
}}
.field label {{
    display: block;
    font-size: 11px;
    color: var(--text-secondary);
    letter-spacing: 1px;
    text-transform: uppercase;
    margin-bottom: 6px;
}}
.field input {{
    width: 100%;
    padding: 10px 12px;
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--text-primary);
    font-family: var(--font-mono);
    font-size: 14px;
    outline: none;
    transition: border-color 0.2s;
}}
.field input:focus {{
    border-color: var(--accent-green);
}}
.btn-login {{
    width: 100%;
    padding: 12px;
    background: var(--accent-green);
    color: var(--bg-primary);
    border: none;
    border-radius: 4px;
    font-family: var(--font-mono);
    font-size: 14px;
    font-weight: bold;
    letter-spacing: 2px;
    text-transform: uppercase;
    cursor: pointer;
    transition: opacity 0.2s;
    margin-top: 8px;
}}
.btn-login:hover {{ opacity: 0.85; }}
.error-msg {{
    background: rgba(255,51,51,0.1);
    border: 1px solid var(--accent-red);
    border-radius: 4px;
    padding: 10px 12px;
    color: var(--accent-red);
    font-size: 12px;
    margin-bottom: 18px;
    text-align: center;
}}
.logo-img {{
    text-align: center;
    margin-bottom: 4px;
}}
.logo-img img {{
    width: 360px;
    height: auto;
    object-fit: contain;
}}
.footer {{
    text-align: center;
    margin-top: 24px;
    font-size: 10px;
    color: var(--text-secondary);
    letter-spacing: 1px;
}}
</style>
</head>
<body>
<div class="login-wrapper">
  <div class="logo-img">
    <img src="/static/cyberdragonlogo_edge_v2.png" alt="CyberDragon Edge">
  </div>
  <div class="logo">
    <h1>CYBER<span>DRAGON</span></h1>
    <div class="subtitle">Edge Collector - Secure Access</div>
  </div>
  <div class="login-card">
    <h2>// Authentication Required</h2>
    {err_block}
    <form method="post" action="/auth/login">
      <div class="field">
        <label>Username</label>
        <input type="text" name="username" required autocomplete="username" autofocus>
      </div>
      <div class="field">
        <label>Password</label>
        <input type="password" name="password" required autocomplete="current-password">
      </div>
      <button type="submit" class="btn-login">Sign In</button>
    </form>
  </div>
  <div class="footer">PASSIVE MODE &bull; READ-ONLY DASHBOARD &bull; OT SECURE</div>
</div>
</body>
</html>"""


@router.get("/login", response_class=HTMLResponse)
def login_page(error: str = "") -> str:
    """Serve login form. POST to /auth/login with form data."""
    return _login_html(error=error)


def _client_ip(request: Request) -> str:
    """Client IP for audit; prefer X-Forwarded-For in LAN proxy setups."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


@router.post("/login", response_model=Token)
def login(
    request: Request,
    response: Response,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: Annotated[Session, Depends(get_db)],
    config: Annotated[AuthConfig, Depends(get_auth_config)],
) -> Token:
    """
    Authenticate username/password. Returns JWT.
    Sets httpOnly cookie for browser dashboard. Lockout after 5 failures (15 min).
    """
    ip = _client_ip(request)
    username, password = form.username, form.password
    user = db.query(User).filter(User.username == username).first()

    # Append audit log (caller commits)
    def log_attempt(success: bool, uid: int | None = None) -> None:
        db.add(
            LoginLog(
                user_id=uid,
                username_attempted=username,
                ip_address=ip,
                success=success,
            )
        )

    is_browser = "application/x-www-form-urlencoded" in (request.headers.get("content-type") or "")

    def _fail(detail: str, status_code: int = status.HTTP_401_UNAUTHORIZED):
        if is_browser:
            return RedirectResponse(
                url=f"/auth/login?error={detail.replace(' ', '+')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        raise HTTPException(status_code=status_code, detail=detail)

    if not user:
        log_attempt(False)
        db.commit()
        return _fail("Invalid username or password")

    if user.is_locked():
        log_attempt(False, user.id)
        db.commit()
        return _fail("Account locked due to failed attempts. Try again later.", status.HTTP_423_LOCKED)

    if not verify_password(password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= config.lockout_after_failures:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=config.lockout_minutes)
        log_attempt(False, user.id)
        db.commit()
        return _fail("Invalid username or password")

    # Success: reset lockout and attempts
    user.failed_attempts = 0
    user.locked_until = None
    log_attempt(True, user.id)
    db.commit()

    token = create_access_token(config, subject=user.username)
    # Cookie for server-rendered dashboard (httpOnly, sameSite for OT LAN)
    cookie_kw = dict(
        key="access_token",
        value=token,
        httponly=True,
        max_age=config.access_token_expire_minutes * 60,
        samesite="lax",
    )
    response.set_cookie(**cookie_kw)
    if is_browser:
        redir = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        redir.set_cookie(**cookie_kw)
        return redir
    return Token(access_token=token, token_type="bearer")


@router.get("/logout")
def logout() -> RedirectResponse:
    """Clear auth cookie and redirect to login."""
    resp = RedirectResponse(url="/auth/login", status_code=status.HTTP_302_FOUND)
    resp.delete_cookie("access_token")
    return resp


@router.post("/create-user", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    db: Annotated[Session, Depends(get_db)],
    _admin: Annotated[User, Depends(require_admin)],
) -> UserResponse:
    """Admin-only: create a new user. Password is hashed; never stored plaintext."""
    if db.query(User).filter(User.username == body.username).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username already exists")
    user = User(
        username=body.username,
        password_hash=hash_password(body.password),
        role=body.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)
