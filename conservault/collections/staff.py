from __future__ import annotations

from .. import codec as c
from ..registry import audit

ROLES = ("restorer", "reviewer", "curator")


def profile(desk, name):
    value = desk.row("SELECT * FROM staff WHERE name=?", (c.identifier(name),))
    if value is None:
        raise c.Error("unknown_staff", "工作人员未登记")
    return value


def require(desk, name, *roles):
    worker = profile(desk, name)
    if not worker["enabled"] or (roles and worker["role"] not in roles):
        raise c.Error("outside_scope", "当前岗位无权办理")
    return worker


def bootstrap(desk, name):
    c.identifier(name)
    prior = desk.row("SELECT * FROM staff WHERE role='curator' LIMIT 1")
    if prior:
        c.required(prior["name"] == name, "already_initialized", "已有档案管理员")
        return dict(prior)
    desk.run("INSERT INTO staff VALUES (?,'curator',1)", (name,))
    audit(desk, "curator_registered", name, name, {})
    return dict(profile(desk, name))


def change(desk, actor, name, role, enabled):
    require(desk, actor, "curator")
    prior = desk.row("SELECT * FROM staff WHERE name=?", (c.identifier(name),))
    c.options("restorer", "reviewer")(role)
    c.required(prior is None or prior["role"] != "curator", "protected_staff", "无法从日常操作修改管理员")
    attributes = (role, int(enabled))
    if prior is None or (prior["role"], prior["enabled"]) != attributes:
        desk.run("INSERT INTO staff VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET role=excluded.role,enabled=excluded.enabled",
                 (name, *attributes))
        audit(desk, "staff_changed", actor, name, {"role": role, "enabled": enabled})
    return dict(profile(desk, name))


def roster(desk, actor, after, limit):
    require(desk, actor, "curator")
    rows = desk.list("SELECT * FROM staff WHERE name>? ORDER BY name LIMIT ?", (after, limit + 1))
    entries = [dict(row) for row in rows[:limit]]
    return {"staff": entries, "next": entries[-1]["name"] if len(rows) > limit else None}
