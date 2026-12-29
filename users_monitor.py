"""Usuarios locales y sesiones (nunca lee contraseñas ni hashes)."""
from __future__ import annotations

import json
import logging

import psutil

from settings import IS_WINDOWS, is_admin, run_command, run_powershell, system_tool

log = logging.getLogger("cybermonitor")

# Los grupos se buscan por SID: sus nombres cambian según el idioma de Windows.
WINDOWS_USERS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$members = @{}
$complete = $true
foreach ($g in Get-LocalGroup) {
  $names = @()
  try {
    $names = @(Get-LocalGroupMember -SID $g.SID | ForEach-Object { $_.SID.Value })
  } catch {
    try {
      $adsi = [ADSI]("WinNT://./" + $g.Name + ",group")
      $names = @($adsi.psbase.Invoke('Members') | ForEach-Object {
        $bytes = $_.GetType().InvokeMember('objectSid','GetProperty',$null,$_,$null)
        (New-Object System.Security.Principal.SecurityIdentifier($bytes,0)).Value })
    } catch { if ($g.SID.Value -eq 'S-1-5-32-544') { $complete = $false } }
  }
  foreach ($sid in $names) {
    if (-not $members.ContainsKey($sid)) { $members[$sid] = @() }
    $members[$sid] += @{ name = $g.Name; sid = $g.SID.Value }
  }
}
$users = @(Get-LocalUser | ForEach-Object {
  $last = $null
  if ($_.LastLogon) { $last = ([DateTimeOffset]$_.LastLogon).ToUnixTimeSeconds() }
  @{ name = $_.Name; sid = $_.SID.Value; enabled = [bool]$_.Enabled; last = $last
     description = [string]$_.Description; groups = @($members[$_.SID.Value]) }
})
@{ users = $users; complete = $complete } | ConvertTo-Json -Depth 5 -Compress
"""


def parse_windows_users(output: str) -> list[dict]:
    payload = json.loads(output)
    users = []
    for raw in payload["users"]:
        groups = [g for g in raw.get("groups") or [] if g]
        admin = any(g["sid"] == "S-1-5-32-544" for g in groups)
        if not admin and not payload.get("complete", True):
            admin = None
        users.append({
            "name": raw["name"], "uid": raw["sid"],
            "status": "Activo" if raw["enabled"] else "Deshabilitado", "admin": admin,
            "groups": ", ".join(g["name"] for g in groups), "info": raw.get("description") or "",
            "last_logon": raw.get("last") or 0})
    return users


class UsersMonitor:
    def __init__(self):
        self.error = ""

    def list_users(self) -> list[dict] | None:
        """None si la consulta falla: así no se interpreta como usuarios borrados."""
        try:
            users = self._windows_users() if IS_WINDOWS else self._unix_users()
            self.error = ""
            return users
        except Exception as exc:
            log.warning("No se pudieron listar usuarios: %s", exc)
            self.error = str(exc)[:200]
            return None

    def _windows_users(self) -> list[dict]:
        return parse_windows_users(run_powershell(WINDOWS_USERS_SCRIPT))

    def _unix_users(self) -> list[dict]:
        import grp
        import pwd
        groups = grp.getgrall()
        locked = self._lock_states()
        users = []
        for entry in pwd.getpwall():
            mine = [g.gr_name for g in groups
                    if entry.pw_name in g.gr_mem or g.gr_gid == entry.pw_gid]
            interactive = not entry.pw_shell.endswith(("nologin", "false", "sync"))
            if locked.get(entry.pw_name) == "L" and interactive:
                status = "Bloqueado"
            elif not interactive:
                status = "Cuenta de servicio"
            else:
                status = "Activo"
            users.append({
                "name": entry.pw_name, "uid": entry.pw_uid, "status": status,
                "admin": entry.pw_uid == 0 or bool({"sudo", "wheel", "admin"} & set(mine)),
                "groups": ", ".join(mine), "info": entry.pw_shell, "last_logon": 0})
        return users

    @staticmethod
    def _lock_states() -> dict[str, str]:
        """`passwd -S` informa el estado (L/P/NP) sin exponer hashes."""
        tool = system_tool("passwd")
        if not tool or not is_admin():
            return {}
        result = run_command([tool, "-S", "-a"], 15)
        return {p[0]: p[1][0] for line in result.stdout.splitlines()
                if len(p := line.split()) > 1}

    @staticmethod
    def diff_users(before: list[dict], after: list[dict]) -> list[dict]:
        old = {str(u["uid"]) + u["name"]: u for u in before}
        new = {str(u["uid"]) + u["name"]: u for u in after}
        changes = [{"kind": "created", "name": new[k]["name"]} for k in new.keys() - old.keys()]
        changes += [{"kind": "removed", "name": old[k]["name"]} for k in old.keys() - new.keys()]
        for key in new.keys() & old.keys():
            a, b = old[key], new[key]
            if a["admin"] is False and b["admin"]:
                changes.append({"kind": "admin_granted", "name": b["name"]})
            elif a["admin"] and b["admin"] is False:
                changes.append({"kind": "admin_revoked", "name": b["name"]})
            if a["status"] != b["status"]:
                changes.append({"kind": "status", "name": b["name"],
                                "before": a["status"], "after": b["status"]})
        # Una cuenta nueva que ya es administradora también genera la alerta crítica.
        changes += [{"kind": "admin_granted", "name": new[k]["name"]}
                    for k in new.keys() - old.keys() if new[k]["admin"]]
        return changes

    @staticmethod
    def list_sessions() -> list[dict]:
        sessions = []
        for s in psutil.users():
            sessions.append({"name": s.name, "terminal": s.terminal or "", "host": s.host or "",
                             "started": s.started, "pid": s.pid or ""})
        return sessions

    @staticmethod
    def session_key(session: dict) -> str:
        return "|".join((session["name"], session["terminal"], session["host"],
                         str(int(session["started"]))))
