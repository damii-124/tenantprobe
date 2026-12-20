"""Deliberately vulnerable multi-tenant FastAPI application (synthetic data only).

`build_app(vulns)` returns an app plus its database engine. `vulns` is a set of
seeded fault ids (see VULNERABILITIES). An empty set is the secure variant.
Never deploy this application: it exists to be attacked by the test framework.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import ForeignKey, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool

# fault id -> (description, operation ids it affects)
VULNERABILITIES: dict[str, tuple[str, list[str]]] = {
    "V01_project_read_no_tenant": ("GET /projects/{id} omits the tenant check", ["projects.read"]),
    "V02_document_read_no_tenant": ("GET /documents/{id} omits the tenant check", ["documents.read"]),
    "V03_invoice_update_no_tenant": ("PUT /invoices/{id} omits the tenant check", ["invoices.update"]),
    "V04_document_delete_no_tenant": ("DELETE /documents/{id} omits the tenant check", ["documents.delete"]),
    "V05_project_list_leak": ("GET /projects returns every tenant's rows", ["projects.list"]),
    "V06_project_create_body_tenant": ("POST /projects trusts tenant_id from the JSON body", ["projects.create"]),
    "V07_nested_route_mismatch": ("GET /projects/{p}/documents/{d} only checks the project", ["documents.read_nested"]),
    "V08_viewer_can_write": ("Viewer role may update invoices (role check missing)", ["invoices.update"]),
    "V09_write_then_deny": ("PUT /invoices/{id} writes before the tenant check, then returns 403", ["invoices.update"]),
    "V10_bulk_cross_tenant": ("POST /documents/bulk returns documents of any tenant", ["documents.bulk"]),
    "V11_invoice_read_no_tenant": ("GET /invoices/{id} omits the tenant check", ["invoices.read"]),
    "V12_invoice_delete_no_tenant": ("DELETE /invoices/{id} omits the tenant check", ["invoices.delete"]),
}


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    role: Mapped[str] = mapped_column(String)
    email: Mapped[str] = mapped_column(String)
    token: Mapped[str] = mapped_column(String, unique=True)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    owner_user_id: Mapped[str] = mapped_column(String)
    name: Mapped[str] = mapped_column(String)


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"))
    owner_user_id: Mapped[str] = mapped_column(String)
    content: Mapped[str] = mapped_column(String)


class Invoice(Base):
    __tablename__ = "invoices"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    customer_id: Mapped[str] = mapped_column(String)
    amount: Mapped[int] = mapped_column()
    status: Mapped[str] = mapped_column(String)


TABLES = [Tenant, User, Project, Document, Invoice]


class ProjectIn(BaseModel):
    name: str
    tenant_id: str | None = None


class InvoiceIn(BaseModel):
    amount: int | None = None
    status: str | None = None


class BulkIn(BaseModel):
    ids: list[str]


def _project(p: Project) -> dict[str, Any]:
    return {"id": p.id, "tenant_id": p.tenant_id, "name": p.name}


def _doc(d: Document) -> dict[str, Any]:
    return {"id": d.id, "tenant_id": d.tenant_id, "project_id": d.project_id, "content": d.content}


def _invoice(i: Invoice) -> dict[str, Any]:
    return {"id": i.id, "tenant_id": i.tenant_id, "amount": i.amount, "status": i.status}


@dataclass
class BuiltApp:
    app: FastAPI
    engine: Any
    session_factory: Any


def build_app(vulns: set[str] | frozenset[str] = frozenset()) -> BuiltApp:
    unknown = set(vulns) - set(VULNERABILITIES)
    if unknown:
        raise ValueError(f"unknown vulnerability ids: {sorted(unknown)}")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    app = FastAPI(title="tenantprobe sample SaaS (deliberately vulnerable)")
    v = set(vulns)

    def db():
        with SessionLocal() as s:
            yield s

    def current_user(authorization: str | None = Header(default=None), s: Session = Depends(db)) -> User:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing token")
        u = s.scalar(select(User).where(User.token == authorization[7:]))
        if u is None:
            raise HTTPException(401, "invalid token")
        return u

    def forbid():
        raise HTTPException(403, "forbidden")

    def can_write(u: User) -> bool:
        return u.role in ("admin", "member")

    # ---- projects ----
    @app.get("/projects")
    def list_projects(u: User = Depends(current_user), s: Session = Depends(db)):
        q = select(Project)
        if "V05_project_list_leak" not in v:
            q = q.where(Project.tenant_id == u.tenant_id)
        return [_project(p) for p in s.scalars(q.order_by(Project.id))]

    @app.get("/projects/{pid}")
    def get_project(pid: str, u: User = Depends(current_user), s: Session = Depends(db)):
        p = s.get(Project, pid)
        if p is None:
            raise HTTPException(404, "not found")
        if "V01_project_read_no_tenant" not in v and p.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        return _project(p)

    @app.post("/projects", status_code=201)
    def create_project(body: ProjectIn, u: User = Depends(current_user), s: Session = Depends(db)):
        if not can_write(u):
            forbid()
        tenant = body.tenant_id if ("V06_project_create_body_tenant" in v and body.tenant_id) else u.tenant_id
        count = len(s.scalars(select(Project)).all())
        p = Project(id=f"p-new-{count + 1}", tenant_id=tenant, owner_user_id=u.id, name=body.name)
        s.add(p)
        s.commit()
        return _project(p)

    # ---- documents ----
    @app.get("/documents/{did}")
    def get_document(did: str, u: User = Depends(current_user), s: Session = Depends(db)):
        d = s.get(Document, did)
        if d is None:
            raise HTTPException(404, "not found")
        if "V02_document_read_no_tenant" not in v and d.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        return _doc(d)

    @app.delete("/documents/{did}", status_code=204)
    def delete_document(did: str, u: User = Depends(current_user), s: Session = Depends(db)):
        d = s.get(Document, did)
        if d is None:
            raise HTTPException(404, "not found")
        if "V04_document_delete_no_tenant" not in v and d.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        if not can_write(u):
            forbid()
        s.delete(d)
        s.commit()

    @app.get("/projects/{pid}/documents/{did}")
    def get_nested(pid: str, did: str, u: User = Depends(current_user), s: Session = Depends(db)):
        p = s.get(Project, pid)
        if p is None or p.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        d = s.get(Document, did)
        if d is None:
            raise HTTPException(404, "not found")
        if "V07_nested_route_mismatch" in v:
            return _doc(d)
        if d.project_id != pid or d.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        return _doc(d)

    @app.post("/documents/bulk")
    def bulk_documents(body: BulkIn, u: User = Depends(current_user), s: Session = Depends(db)):
        out = []
        for did in body.ids:
            d = s.get(Document, did)
            if d is None:
                continue
            if "V10_bulk_cross_tenant" in v or d.tenant_id == u.tenant_id:
                out.append(_doc(d))
        return out

    # ---- invoices ----
    @app.get("/invoices/{iid}")
    def get_invoice(iid: str, u: User = Depends(current_user), s: Session = Depends(db)):
        i = s.get(Invoice, iid)
        if i is None:
            raise HTTPException(404, "not found")
        if "V11_invoice_read_no_tenant" not in v and i.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        return _invoice(i)

    @app.put("/invoices/{iid}")
    def update_invoice(iid: str, body: InvoiceIn, u: User = Depends(current_user), s: Session = Depends(db)):
        i = s.get(Invoice, iid)
        if i is None:
            raise HTTPException(404, "not found")
        if "V08_viewer_can_write" not in v and not can_write(u):
            forbid()
        if "V09_write_then_deny" in v:
            # fault: mutate and commit first, authorize afterwards
            if body.amount is not None:
                i.amount = body.amount
            if body.status is not None:
                i.status = body.status
            s.commit()
            if i.tenant_id != u.tenant_id:
                forbid()
            return _invoice(i)
        if "V03_invoice_update_no_tenant" not in v and i.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        if body.amount is not None:
            i.amount = body.amount
        if body.status is not None:
            i.status = body.status
        s.commit()
        return _invoice(i)

    @app.delete("/invoices/{iid}", status_code=204)
    def delete_invoice(iid: str, u: User = Depends(current_user), s: Session = Depends(db)):
        i = s.get(Invoice, iid)
        if i is None:
            raise HTTPException(404, "not found")
        if "V12_invoice_delete_no_tenant" not in v and i.tenant_id != u.tenant_id:
            raise HTTPException(404, "not found")
        if not can_write(u):
            forbid()
        s.delete(i)
        s.commit()

    return BuiltApp(app=app, engine=engine, session_factory=SessionLocal)
