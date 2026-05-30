"""
Tasks API — monolito con FastAPI + SQLAlchemy + JWT
Estructura del archivo:
  1. Config & DB
  2. Modelos (tablas)
  3. Schemas Pydantic (validación)
  4. Seguridad (hashing, JWT)
  5. Dependencias
  6. Rutas: /auth
  7. Rutas: /tasks
  8. App init
"""

from datetime import datetime, timedelta, timezone
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, field_validator
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker


# ── 1. Config & DB ────────────────────────────────────────────────────────────


DATABASE_URL = "sqlite:///./tasks.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)

SECRET_KEY = "cambia-esto-por-una-clave-secreta-larga-en-produccion"
ALGORITHM  = "HS256"
TOKEN_EXPIRE_MINUTES = 60


# ── 2. Modelos ────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id         = Column(Integer, primary_key=True, index=True)
    email      = Column(String(120), unique=True, index=True, nullable=False)
    username   = Column(String(80), unique=True, index=True, nullable=False)
    hashed_pw  = Column(String(255), nullable=False)
    is_active  = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    tasks = relationship("Task", back_populates="owner", cascade="all, delete")


class Task(Base):
    __tablename__ = "tasks"

    id          = Column(Integer, primary_key=True, index=True)
    title       = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    done        = Column(Boolean, default=False)
    created_at  = Column(DateTime, default=datetime.utcnow)
    updated_at  = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    owner_id    = Column(Integer, ForeignKey("users.id"), nullable=False)

    owner = relationship("User", back_populates="tasks")


# ── 3. Schemas Pydantic ───────────────────────────────────────────────────────

# — Auth —
class UserRegister(BaseModel):
    email:    EmailStr
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def username_valid(cls, v: str) -> str:
        if len(v) < 3:
            raise ValueError("El username debe tener al menos 3 caracteres.")
        return v.strip()

    @field_validator("password")
    @classmethod
    def password_valid(cls, v: str) -> str:
        if len(v) < 6:
            raise ValueError("La password debe tener al menos 6 caracteres.")
        return v


class UserOut(BaseModel):
    id:         int
    email:      str
    username:   str
    is_active:  bool
    created_at: datetime

    model_config = {"from_attributes": True}


class Token(BaseModel):
    access_token: str
    token_type:   str


# — Tasks —
class TaskCreate(BaseModel):
    title:       str
    description: str | None = None

    @field_validator("title")
    @classmethod
    def title_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("El título no puede estar vacío.")
        return v.strip()


class TaskUpdate(BaseModel):
    title:       str | None = None
    description: str | None = None
    done:        bool | None = None


class TaskOut(BaseModel):
    id:          int
    title:       str
    description: str | None
    done:        bool
    created_at:  datetime
    updated_at:  datetime
    owner_id:    int

    model_config = {"from_attributes": True}


# ── 4. Seguridad ──────────────────────────────────────────────────────────────

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(data: dict) -> str:
    payload = data.copy()
    expire  = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload.update({"exp": expire})
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expirado.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token inválido.")


# ── 5. Dependencias ───────────────────────────────────────────────────────────

def get_db():
    """Abre una sesión de DB y la cierra al terminar el request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db:    Annotated[Session, Depends(get_db)],
) -> User:
    """Valida el JWT y devuelve el usuario autenticado."""
    payload = decode_token(token)
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=401, detail="Token sin usuario.")
    user = db.get(User, int(user_id))
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Usuario no encontrado o inactivo.")
    return user


# Tipos con alias para usar en las rutas con Depends
DB   = Annotated[Session, Depends(get_db)]
Auth = Annotated[User, Depends(get_current_user)]


# ── 6. Rutas /auth ────────────────────────────────────────────────────────────

app = FastAPI(
    title="Tasks API",
    description="API REST de tareas con autenticación JWT.",
    version="1.0.0",
)


@app.post("/auth/register", response_model=UserOut, status_code=201, tags=["auth"])
def register(body: UserRegister, db: DB):
    """Registra un nuevo usuario."""
    if db.query(User).filter(User.email == body.email).first():
        raise HTTPException(400, "El email ya está registrado.")
    if db.query(User).filter(User.username == body.username).first():
        raise HTTPException(400, "El username ya está en uso.")

    user = User(
        email=body.email,
        username=body.username,
        hashed_pw=hash_password(body.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post("/auth/login", response_model=Token, tags=["auth"])
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()], db: DB):
    """
    Login con username + password.
    Devuelve un JWT para usar en los endpoints protegidos.
    """
    user = db.query(User).filter(User.username == form.username).first()
    if not user or not verify_password(form.password, user.hashed_pw):
        raise HTTPException(status_code=401, detail="Credenciales incorrectas.")

    token = create_access_token({"sub": str(user.id)})
    return {"access_token": token, "token_type": "bearer"}


@app.get("/auth/me", response_model=UserOut, tags=["auth"])
def me(current_user: Auth):
    """Devuelve el usuario autenticado (requiere JWT)."""
    return current_user


# ── 7. Rutas /tasks ───────────────────────────────────────────────────────────

@app.get("/tasks", response_model=list[TaskOut], tags=["tasks"])
def list_tasks(current_user: Auth, db: DB):
    """Lista todas las tareas del usuario autenticado."""
    return db.query(Task).filter(Task.owner_id == current_user.id).all()


@app.post("/tasks", response_model=TaskOut, status_code=201, tags=["tasks"])
def create_task(body: TaskCreate, current_user: Auth, db: DB):
    """Crea una nueva tarea para el usuario autenticado."""
    task = Task(**body.model_dump(), owner_id=current_user.id)
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


@app.get("/tasks/{task_id}", response_model=TaskOut, tags=["tasks"])
def get_task(task_id: int, current_user: Auth, db: DB):
    """Devuelve una tarea por ID (solo si pertenece al usuario)."""
    task = db.get(Task, task_id)
    if not task or task.owner_id != current_user.id:
        raise HTTPException(404, "Tarea no encontrada.")
    return task


@app.patch("/tasks/{task_id}", response_model=TaskOut, tags=["tasks"])
def update_task(task_id: int, body: TaskUpdate, current_user: Auth, db: DB):
    """
    Actualiza parcialmente una tarea.
    Podés mandar solo los campos que querés cambiar.
    """
    task = db.get(Task, task_id)
    if not task or task.owner_id != current_user.id:
        raise HTTPException(404, "Tarea no encontrada.")

    updates = body.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(task, field, value)

    task.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(task)
    return task


@app.delete("/tasks/{task_id}", tags=["tasks"])
def delete_task(task_id: int, current_user: Auth, db: DB):
    """Elimina una tarea (solo si pertenece al usuario)."""
    task = db.get(Task, task_id)
    if not task or task.owner_id != current_user.id:
        raise HTTPException(404, "Tarea no encontrada.")
    db.delete(task)
    db.commit()
    return {"message": f"Tarea {task_id} eliminada."}


# ── 8. App init ───────────────────────────────────────────────────────────────

@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
